package govsnapshot

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// Fixed placeholders; every key is generated at run time.
const (
	tenantA = "01990000-0000-7000-8000-00000000000a"
	tenantB = "01990000-0000-7000-8000-00000000000b"
	agentA  = "01990000-0000-7000-8000-0000000000a1"
	agentB  = "01990000-0000-7000-8000-0000000000a2"
	zeroHex = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func newSigner(t *testing.T, keyID string) *Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(keyID, key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pub(s *Signer) *ecdsa.PublicKey { return &s.key.PublicKey }

func newVerifier(t *testing.T, tenant string, signers ...*Signer) *Verifier {
	t.Helper()
	keys := map[string]*ecdsa.PublicKey{}
	for _, s := range signers {
		keys[s.KeyID()] = pub(s)
	}
	v, err := NewVerifier(tenant, keys, Window{TTL: 30 * time.Second, Skew: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// fixture is one row of every kind, given out of key order and with a non-canonical JSON schema.
func fixture(tenant string, sequence int64) Snapshot {
	return Snapshot{TenantID: tenant, Sequence: sequence, BuiltAt: t0.Add(-time.Minute), Kinds: Kinds{
		ToolVersions: []ToolVersion{
			{Name: "crm.lookup", Ordinal: 2, JSONSchema: json.RawMessage(`{"type": "object", "properties": {"id": {"type": "string"}}}`),
				BaseRisk: "low", Reversibility: "reversible", Environments: []string{"prod", "dev"},
				Output: OutputAttributes{Approved: true, Classification: "internal"}, OutputSchema: json.RawMessage(`{"type":"object"}`)},
			{Name: "crm.lookup", Ordinal: 1, JSONSchema: json.RawMessage(`{}`), BaseRisk: "high", Reversibility: "irreversible",
				Environments: []string{}, Pending: true, Output: OutputAttributes{Classification: "secret", ReadsPrivateData: true,
					IngestsUntrustedContent: true, ExternalEgress: true}},
			{Name: "billing.refund", Ordinal: 1, JSONSchema: json.RawMessage(`{}`), BaseRisk: "medium", Reversibility: "compensable",
				Environments: []string{"prod"}, Upstream: Upstream{Server: "billing", Name: "refund", DefinitionSHA256: zeroHex}, Quarantined: true},
		},
		Delegations: []Delegation{{ID: "01990000-0000-7000-8000-0000000000d1", Grantor: agentA, Grantee: agentB,
			Capabilities: []string{"crm.lookup"}, Environments: []string{"prod"}, NotBefore: "2026-12-06T11:00:00.123456Z",
			ExpiresAt: "2026-12-07T11:00:00.000000Z", ChainDepth: 1, Sponsor: agentA, State: "active", CreatedAt: "2026-12-06T10:59:59.000001Z"}},
		Agents: []Agent{
			{ID: agentB, Sponsor: agentA, AttachmentMode: "attached", ControlMode: "governed", ObservationTraces: "required"},
			{ID: agentA, Sponsor: agentA, AttachmentMode: "attached", ControlMode: "governed", ObservationTraces: "off"},
		},
		TrustScores:     []TrustScore{{AgentID: agentA, TrustScore: 70}},
		BlastRadius:     []BlastRadius{{ToolName: "crm.lookup", ToolVersion: 2, BlastRadius: 3}},
		HighConsequence: []HighConsequence{{ToolName: "billing.refund", ToolVersion: 1, HighConsequence: true}},
		PolicyVersion: &PolicyVersion{TenantID: tenant, Version: 3, TemplateID: "baseline", TemplateDigest: zeroHex,
			Overlay: `{"rules": []}`, OverlayDigest: zeroHex, ContentDigest: zeroHex, SigningKeyID: "placeholder-policy-key",
			Signature: "placeholder-policy-signature", PublishedAt: "2026-12-06T10:00:00.654321Z"},
	}}
}

func signSnapshot(t *testing.T, s *Signer, snap Snapshot) (Snapshot, []byte) {
	t.Helper()
	signed, wire, err := s.SignSnapshot(snap)
	if err != nil {
		t.Fatal(err)
	}
	return signed, wire
}

func signHead(t *testing.T, s *Signer, tenant string, sequence int64, digest string, at time.Time, ttl int) []byte {
	t.Helper()
	_, wire, err := s.SignHead(Head{TenantID: tenant, Sequence: sequence, SnapshotDigest: digest, IssuedAt: at, TTLSeconds: ttl})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// replaceOnce is wire with old replaced by new, which must occur exactly once.
func replaceOnce(t *testing.T, wire []byte, old, new string) []byte {
	t.Helper()
	if n := bytes.Count(wire, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times in %s", old, n, wire)
	}
	return bytes.Replace(wire, []byte(old), []byte(new), 1)
}

// resign is snap's body signed under domain (raw: SHA-256 of the body alone, the kill convention) by s.
func resign(t *testing.T, s *Signer, snap Snapshot, domain string, raw bool) []byte {
	t.Helper()
	body, err := json.Marshal(snap.body())
	if err != nil {
		t.Fatal(err)
	}
	hash := signedHash(domain, body)
	if raw {
		sum := sha256.Sum256(body)
		hash = sum[:]
	}
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, hash)
	if err != nil {
		t.Fatal(err)
	}
	snap.Signature = base64.StdEncoding.EncodeToString(sig)
	wire, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func wantErr(t *testing.T, name string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: err = %v, want %v", name, err, want)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	s := newSigner(t, "gov-1")
	signed, wire := signSnapshot(t, s, fixture(tenantA, 7))
	if !bytes.HasPrefix(wire, []byte(`{"schema":"ent-harness.governance.snapshot.v1","tenant_id":"`+tenantA+`","sequence":7,"built_at":"2026-12-06T11:59:00Z","tool_versions":[{"name":"billing.refund"`)) {
		t.Errorf("wire does not start in canonical member order: %.200s", wire)
	}
	if !bytes.Contains(wire, []byte(`"json_schema":{"properties":{"id":{"type":"string"}},"type":"object"}`)) {
		t.Errorf("json_schema is not canonical: %s", wire)
	}
	if !bytes.Contains(wire, []byte(`"policy_version":{"tenant_id":"`+tenantA+`"`)) || !bytes.HasSuffix(wire, []byte(`","key_id":"gov-1","signature":"`+signed.Signature+`"}`)) {
		t.Errorf("wire does not end with digest, key_id, signature: %s", wire)
	}
	got, err := newVerifier(t, tenantA, s).Snapshot(wire)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Digest != signed.Digest || got.Sequence != 7 || len(got.ToolVersions) != 3 || got.ToolVersions[0].Name != "billing.refund" ||
		got.ToolVersions[1].Ordinal != 1 || got.Agents[0].ID != agentA || got.PolicyVersion == nil {
		t.Errorf("verified snapshot = %+v", got)
	}
	again, err := json.Marshal(got)
	if err != nil || !bytes.Equal(again, wire) {
		t.Errorf("re-encoding the verified snapshot differs: %v", err)
	}
	head := signHead(t, s, tenantA, 7, signed.Digest, t0, 30)
	if !bytes.HasPrefix(head, []byte(`{"schema":"ent-harness.governance.head.v1","tenant_id":"`+tenantA+`","sequence":7,"snapshot_digest":"`+signed.Digest+`","issued_at":"2026-12-06T12:00:00Z","ttl_seconds":30,"digest":"sha256:`)) {
		t.Errorf("head wire = %s", head)
	}
	if h, err := newVerifier(t, tenantA, s).Head(head); err != nil || h.SnapshotDigest != signed.Digest {
		t.Errorf("verify head: %+v %v", h, err)
	}
}

func TestStrictCanonical(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	signed, wire := signSnapshot(t, s, fixture(tenantA, 7))
	cases := []struct {
		name     string
		old, new string
		want     error
	}{
		{"unknown member", `,"digest":`, `,"extra":1,"digest":`, ErrMalformed},
		{"unknown row member", `{"agent_id":`, `{"cost":1,"agent_id":`, ErrMalformed},
		{"missing member", `,"quarantined":true}`, `}`, ErrMalformed},
		{"white space", `"sequence":7,`, `"sequence": 7,`, ErrMalformed},
		{"duplicate member", `"sequence":7,`, `"sequence":7,"sequence":7,`, ErrMalformed},
		{"case-variant member", `"tenant_id":"` + tenantA + `","sequence"`, `"Tenant_id":"` + tenantA + `","sequence"`, ErrMalformed},
		{"unknown schema", `"ent-harness.governance.snapshot.v1"`, `"ent-harness.governance.snapshot.v2"`, ErrSchema},
		{"head schema", `"ent-harness.governance.snapshot.v1"`, `"ent-harness.governance.head.v1"`, ErrSchema},
		{"fractional built_at", `"built_at":"2026-12-06T11:59:00Z"`, `"built_at":"2026-12-06T11:59:00.5Z"`, ErrMalformed},
		{"row time without microseconds", `"expires_at":"2026-12-07T11:00:00.000000Z"`, `"expires_at":"2026-12-07T11:00:00Z"`, ErrMalformed},
		{"json_schema members unsorted", `{"properties":{"id":{"type":"string"}},"type":"object"}`, `{"type":"object","properties":{"id":{"type":"string"}}}`, ErrMalformed},
		{"output_schema not an object", `"output_schema":{"type":"object"}`, `"output_schema":[]`, ErrMalformed},
		{"rows out of key order", `{"id":"` + agentA + `","sponsor":"` + agentA + `","attachment_mode":"attached","control_mode":"governed","observation_traces":"off"},{"id":"` + agentB + `","sponsor":"` + agentA + `","attachment_mode":"attached","control_mode":"governed","observation_traces":"required"}`,
			`{"id":"` + agentB + `","sponsor":"` + agentA + `","attachment_mode":"attached","control_mode":"governed","observation_traces":"required"},{"id":"` + agentA + `","sponsor":"` + agentA + `","attachment_mode":"attached","control_mode":"governed","observation_traces":"off"}`, ErrMalformed},
		{"published_at without microseconds", `"published_at":"2026-12-06T10:00:00.654321Z"`, `"published_at":"2026-12-06T10:00:00Z"`, ErrMalformed},
		{"tenant not a UUIDv7", `"tenant_id":"` + tenantA + `","sequence"`, `"tenant_id":"tenant-a","sequence"`, ErrMalformed},
		{"duplicate key", `"trust_scores":[{"agent_id":"` + agentA + `","trust_score":70}]`, `"trust_scores":[{"agent_id":"` + agentA + `","trust_score":70},{"agent_id":"` + agentA + `","trust_score":70}]`, ErrMalformed},
	}
	for _, c := range cases {
		_, err := v.Snapshot(replaceOnce(t, wire, c.old, c.new))
		wantErr(t, c.name, err, c.want)
	}
	_, err := v.Snapshot(append(bytes.Clone(wire), []byte(`{}`)...))
	wantErr(t, "trailing data", err, ErrMalformed)
	_, err = v.Snapshot(append(bytes.Clone(wire), '\n'))
	wantErr(t, "trailing white space", err, ErrMalformed)
	head := signHead(t, s, tenantA, 7, signed.Digest, t0, 30)
	headCases := []struct {
		name     string
		old, new string
		want     error
	}{
		{"head unknown member", `,"digest":`, `,"extra":1,"digest":`, ErrMalformed},
		{"head unknown schema", `"ent-harness.governance.head.v1"`, `"ent-harness.governance.head.v2"`, ErrSchema},
		{"head fractional issued_at", `"issued_at":"2026-12-06T12:00:00Z"`, `"issued_at":"2026-12-06T12:00:00.5Z"`, ErrMalformed},
		{"head ttl_seconds over 30", `"ttl_seconds":30`, `"ttl_seconds":31`, ErrMalformed},
		{"head naming a malformed digest", `"snapshot_digest":"sha256:`, `"snapshot_digest":"sha256:x`, ErrMalformed},
		{"head sequence 0", `"sequence":7`, `"sequence":0`, ErrMalformed},
	}
	for _, c := range headCases {
		_, err := v.Head(replaceOnce(t, head, c.old, c.new))
		wantErr(t, c.name, err, c.want)
	}
	unsigned := map[string]Snapshot{"tenant not a UUIDv7": fixture("tenant-a", 7), "sequence 0": fixture(tenantA, 0)}
	for name, snap := range unsigned {
		_, _, err := s.SignSnapshot(snap)
		wantErr(t, "sign: "+name, err, ErrMalformed)
	}
	other := fixture(tenantA, 7)
	other.Schema = "ent-harness.governance.snapshot.v2"
	_, _, err = s.SignSnapshot(other)
	wantErr(t, "sign: another schema", err, ErrSchema)
	_, _, err = s.SignHead(Head{Schema: "ent-harness.governance.head.v2", TenantID: tenantA, Sequence: 1, SnapshotDigest: zeroHex, IssuedAt: t0, TTLSeconds: 30})
	wantErr(t, "sign: another head schema", err, ErrSchema)
	twoVersions := fixture(tenantA, 7)
	twoVersions.ToolVersions = twoVersions.ToolVersions[:2]
	if _, _, err := s.SignSnapshot(twoVersions); err != nil {
		t.Errorf("two versions of one tool: %v", err)
	}
	if _, _, err := s.SignHead(Head{TenantID: tenantA, Sequence: 1, SnapshotDigest: "sha256:xyz", IssuedAt: t0, TTLSeconds: 30}); !errors.Is(err, ErrMalformed) {
		t.Errorf("head naming a malformed digest: %v", err)
	}
}

func TestSizeBounds(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	_, err := v.Head(append([]byte(`{"schema":"ent-harness.governance.head.v1"}`), bytes.Repeat([]byte(" "), 4<<10)...))
	wantErr(t, "head over 4 KiB", err, ErrSize)
	_, err = v.Snapshot(append([]byte(`{"schema":"ent-harness.governance.snapshot.v1"}`), bytes.Repeat([]byte(" "), 16<<20)...))
	wantErr(t, "snapshot over 16 MiB", err, ErrSize)
	_, err = v.Head(nil)
	wantErr(t, "empty head", err, ErrSize)
	big := fixture(tenantA, 1)
	big.ToolVersions = big.ToolVersions[:1]
	big.ToolVersions[0].Description = strings.Repeat("d", 16<<20)
	_, _, err = s.SignSnapshot(big)
	wantErr(t, "signed snapshot over 16 MiB", err, ErrSize)
	kinds := map[string]func(*Snapshot){
		"tool versions": func(x *Snapshot) {
			x.ToolVersions = nil
			for i := 1; i <= MaxToolVersions+1; i++ {
				x.ToolVersions = append(x.ToolVersions, ToolVersion{Name: "t", Ordinal: i, JSONSchema: json.RawMessage(`{}`)})
			}
		},
		"agents": func(x *Snapshot) {
			x.Agents = nil
			for i := 0; i <= MaxAgents; i++ {
				x.Agents = append(x.Agents, Agent{ID: strconv.Itoa(i)})
			}
		},
		"delegations": func(x *Snapshot) {
			x.Delegations = nil
			for i := 0; i <= MaxDelegations; i++ {
				at := "2026-12-06T11:00:00.000000Z"
				x.Delegations = append(x.Delegations, Delegation{ID: strconv.Itoa(i), NotBefore: at, ExpiresAt: at, CreatedAt: at})
			}
		},
	}
	for name, grow := range kinds {
		over := fixture(tenantA, 1)
		grow(&over)
		_, _, err := s.SignSnapshot(over)
		wantErr(t, name+" over the bound", err, ErrSize)
	}
}

func TestKeyringAndSigner(t *testing.T) {
	signers := []*Signer{newSigner(t, "gov-1"), newSigner(t, "gov-2"), newSigner(t, "gov-3"), newSigner(t, "gov-4"), newSigner(t, "gov-5")}
	w := Window{TTL: 30 * time.Second, Skew: 5 * time.Second}
	ring := func(n int) map[string]*ecdsa.PublicKey {
		keys := map[string]*ecdsa.PublicKey{}
		for _, s := range signers[:n] {
			keys[s.KeyID()] = pub(s)
		}
		return keys
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]func() error{
		"no key":    func() error { _, err := NewVerifier(tenantA, ring(0), w); return err },
		"five keys": func() error { _, err := NewVerifier(tenantA, ring(5), w); return err },
		"a P-384 key": func() error {
			_, err := NewVerifier(tenantA, map[string]*ecdsa.PublicKey{"gov-1": &p384.PublicKey}, w)
			return err
		},
		"bad key id": func() error {
			_, err := NewVerifier(tenantA, map[string]*ecdsa.PublicKey{"gov 1": pub(signers[0])}, w)
			return err
		},
		"bad tenant":   func() error { _, err := NewVerifier("tenant-a", ring(1), w); return err },
		"TTL over 30s": func() error { _, err := NewVerifier(tenantA, ring(1), Window{TTL: 31 * time.Second}); return err },
		"skew over 30s": func() error {
			_, err := NewVerifier(tenantA, ring(1), Window{TTL: time.Second, Skew: 31 * time.Second})
			return err
		},
		"P-384 signer": func() error { _, err := NewSigner("gov-1", p384); return err },
	}
	for name, build := range refused {
		wantErr(t, name, build(), ErrConfig)
	}
	v, err := NewVerifier(tenantA, ring(4), w)
	if err != nil {
		t.Fatalf("four keys: %v", err)
	}
	for _, s := range signers[:4] {
		if _, err := v.Snapshot(mustWire(t, s, fixture(tenantA, 1))); err != nil {
			t.Errorf("signed by %s: %v", s.KeyID(), err)
		}
	}
	_, err = v.Snapshot(mustWire(t, signers[4], fixture(tenantA, 1)))
	wantErr(t, "unknown key", err, ErrUnknownKey)
	head := signHead(t, signers[4], tenantA, 1, zeroHex, t0, 30)
	_, err = v.Head(head)
	wantErr(t, "unknown head key", err, ErrUnknownKey)
	swapped := replaceOnce(t, mustWire(t, signers[1], fixture(tenantA, 1)), `"key_id":"gov-2"`, `"key_id":"gov-1"`)
	_, err = v.Snapshot(swapped)
	wantErr(t, "key_id of another trusted key", err, ErrSignature)
}

func mustWire(t *testing.T, s *Signer, snap Snapshot) []byte {
	t.Helper()
	_, wire := signSnapshot(t, s, snap)
	return wire
}

func TestDigestAndSignature(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	signed, wire := signSnapshot(t, s, fixture(tenantA, 7))
	_, err := v.Snapshot(replaceOnce(t, wire, signed.Digest, zeroHex))
	wantErr(t, "another digest", err, ErrDigest)
	_, err = v.Snapshot(replaceOnce(t, wire, `"trust_score":70`, `"trust_score":71`))
	wantErr(t, "body changed, digest kept", err, ErrDigest)
	tampered := signed
	tampered.TrustScores = []TrustScore{{AgentID: agentA, TrustScore: 99}}
	body, _ := json.Marshal(tampered.body())
	tampered.Digest = digestOf(body)
	forged, _ := json.Marshal(tampered)
	_, err = v.Snapshot(forged)
	wantErr(t, "body and digest changed, signature kept", err, ErrSignature)
	other, _ := signSnapshot(t, s, fixture(tenantA, 8))
	_, err = v.Snapshot(replaceOnce(t, wire, signed.Signature, other.Signature))
	wantErr(t, "another document's signature", err, ErrSignature)
	head := signHead(t, s, tenantA, 7, signed.Digest, t0, 30)
	_, err = v.Head(replaceOnce(t, head, `"ttl_seconds":30`, `"ttl_seconds":20`))
	wantErr(t, "head body changed", err, ErrDigest)
}

func TestDomainSeparation(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	signed, _ := signSnapshot(t, s, fixture(tenantA, 7))
	if _, err := v.Snapshot(resign(t, s, signed, SnapshotDomain, false)); err != nil {
		t.Fatalf("control: re-signed under the snapshot domain: %v", err)
	}
	_, err := v.Snapshot(resign(t, s, signed, HeadDomain, false))
	wantErr(t, "snapshot signed under the head domain", err, ErrSignature)
	_, err = v.Snapshot(resign(t, s, signed, "", true))
	wantErr(t, "snapshot signed without a domain (the kill convention)", err, ErrSignature)
	h, _, err := s.SignHead(Head{TenantID: tenantA, Sequence: 7, SnapshotDigest: signed.Digest, IssuedAt: t0, TTLSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	// Known answer: each signature covers SHA-256 of the domain, one NUL byte and the canonical body. The domains and
	// the hash are written out here, never through signedHash or the constants, so a changed domain or a dropped NUL
	// byte fails although the signer and the verifier still agree with each other.
	snapBody, _ := json.Marshal(signed.body())
	headBody, _ := json.Marshal(h.body())
	for _, c := range []struct {
		name, domain, signature string
		body                    []byte
	}{
		{"snapshot", "ent-harness/governance-snapshot/v1", signed.Signature, snapBody},
		{"head", "ent-harness/governance-head/v1", h.Signature, headBody},
	} {
		sum := sha256.Sum256(append(append([]byte(c.domain), 0x00), c.body...))
		der, err := base64.StdEncoding.DecodeString(c.signature)
		if err != nil || !ecdsa.VerifyASN1(pub(s), sum[:], der) {
			t.Errorf("%s signature does not verify over sha256(%q, 0x00, body): %v", c.name, c.domain, err)
		}
	}
	body, _ := json.Marshal(h.body())
	sig, _ := ecdsa.SignASN1(rand.Reader, s.key, signedHash(SnapshotDomain, body))
	h.Signature = base64.StdEncoding.EncodeToString(sig)
	wire, _ := json.Marshal(h)
	_, err = v.Head(wire)
	wantErr(t, "head signed under the snapshot domain", err, ErrSignature)
}

func TestTenantBinding(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	if _, err := v.Snapshot(mustWire(t, s, fixture(tenantA, 1))); err != nil {
		t.Fatalf("control: own tenant: %v", err)
	}
	_, err := v.Snapshot(mustWire(t, s, fixture(tenantB, 1)))
	wantErr(t, "snapshot of another tenant", err, ErrTenant)
	_, err = v.Head(signHead(t, s, tenantB, 1, zeroHex, t0, 30))
	wantErr(t, "head of another tenant", err, ErrTenant)
	foreign := fixture(tenantA, 1)
	foreign.PolicyVersion.TenantID = tenantB
	_, _, err = s.SignSnapshot(foreign)
	wantErr(t, "policy version of another tenant", err, ErrTenant)
	_, wire := signSnapshot(t, s, fixture(tenantA, 1))
	_, err = v.Snapshot(replaceOnce(t, wire, `"policy_version":{"tenant_id":"`+tenantA, `"policy_version":{"tenant_id":"`+tenantB))
	wantErr(t, "served policy version of another tenant", err, ErrTenant)
}

func TestRotationKeepsDigest(t *testing.T) {
	old, next := newSigner(t, "gov-1"), newSigner(t, "gov-2")
	first, firstWire := signSnapshot(t, old, fixture(tenantA, 7))
	held, err := newVerifier(t, tenantA, old).Snapshot(firstWire)
	if err != nil {
		t.Fatal(err)
	}
	again, againWire := signSnapshot(t, next, held)
	if again.Digest != first.Digest || again.Sequence != first.Sequence || !again.BuiltAt.Equal(first.BuiltAt) {
		t.Errorf("re-signed: digest %s sequence %d built_at %s, want %s %d %s", again.Digest, again.Sequence, again.BuiltAt, first.Digest, first.Sequence, first.BuiltAt)
	}
	if again.KeyID != "gov-2" || again.Signature == first.Signature {
		t.Errorf("re-signed key_id %s, signature unchanged %v", again.KeyID, again.Signature == first.Signature)
	}
	both := newVerifier(t, tenantA, old, next)
	for name, wire := range map[string][]byte{"old key": firstWire, "new key": againWire} {
		if _, err := both.Snapshot(wire); err != nil {
			t.Errorf("both keys, %s: %v", name, err)
		}
	}
	only := newVerifier(t, tenantA, next)
	_, err = only.Snapshot(firstWire)
	wantErr(t, "old key removed", err, ErrUnknownKey)
	// A plane holding the old copy takes the re-signed copy as the snapshot it already holds.
	var st State
	st, err = st.AcceptHead(both, signHead(t, old, tenantA, 7, first.Digest, t0, 30), t0)
	if err == nil {
		st, err = st.AcceptSnapshot(both, firstWire)
	}
	if err == nil {
		st, err = st.AcceptHead(both, signHead(t, next, tenantA, 7, again.Digest, t0.Add(10*time.Second), 30), t0.Add(10*time.Second))
	}
	if err != nil {
		t.Fatal(err)
	}
	if want, ok := st.Wants(); ok {
		t.Errorf("after rotation the plane wants %s", want)
	}
	if st, err = st.AcceptSnapshot(both, againWire); err != nil {
		t.Fatalf("re-signed copy: %v", err)
	}
	if p, err := st.Usable(both, t0.Add(10*time.Second)); err != nil || p.Snapshot.KeyID != "gov-2" || p.Snapshot.Digest != first.Digest {
		t.Errorf("usable after rotation: %+v %v", p.Head, err)
	}
}

func TestContentDigest(t *testing.T) {
	base := fixture(tenantA, 1)
	a, err := ContentDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	later := fixture(tenantA, 2)
	later.BuiltAt = t0
	b, err := ContentDigest(later)
	if err != nil || a != b {
		t.Errorf("sequence and built_at changed the content digest: %s %s %v", a, b, err)
	}
	s := newSigner(t, "gov-1")
	first, _ := signSnapshot(t, s, base)
	second, _ := signSnapshot(t, s, later)
	if first.Digest == second.Digest || first.Digest == a {
		t.Errorf("digest must cover sequence and built_at: %s %s (content %s)", first.Digest, second.Digest, a)
	}
	changed := fixture(tenantA, 1)
	changed.TrustScores[0].TrustScore = 71
	if c, err := ContentDigest(changed); err != nil || c == a {
		t.Errorf("a changed row kept the content digest: %s %v", c, err)
	}
}

func TestBoundsMatchKill(t *testing.T) {
	if MaxTTL != kill.MaxTTL || MaxSkew != kill.MaxSkew {
		t.Errorf("MaxTTL %s MaxSkew %s, kill has %s %s", MaxTTL, MaxSkew, kill.MaxTTL, kill.MaxSkew)
	}
}

// TestStandardLibraryOnly: the package (its non-test files) imports the standard library alone.
func TestStandardLibraryOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v", err)
	}
	module := goModule(t)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") || path == module || strings.HasPrefix(path, module+"/") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

// goModule is the module path the repository's go.mod declares: the private module, or the public one in an
// export. Tests compare import paths with it instead of a written module name.
func goModule(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return f[1]
		}
	}
	t.Fatal("go.mod declares no module")
	return ""
}

// forge is snap exactly as given (never normalized) with a valid digest and a valid signature by s: what a faulty
// signer would serve. A refusal of it is therefore the verifier's own check, not the digest's or the signature's.
func forge(t *testing.T, s *Signer, snap Snapshot) []byte {
	t.Helper()
	body, err := json.Marshal(snap.body())
	if err != nil {
		t.Fatal(err)
	}
	snap.Digest, snap.KeyID = digestOf(body), s.keyID
	return resign(t, s, snap, SnapshotDomain, false)
}

// TestStrictRows: every kind's order, every row time, a null JSON schema, a document time with an offset and a null
// list are refused although the digest and the signature are valid; the signer writes an empty list as [].
func TestStrictRows(t *testing.T) {
	s := newSigner(t, "gov-1")
	v := newVerifier(t, tenantA, s)
	two := fixture(tenantA, 7)
	second := two.Delegations[0]
	second.ID = "01990000-0000-7000-8000-0000000000d2"
	two.Delegations = append(two.Delegations, second)
	two.BlastRadius = append(two.BlastRadius, BlastRadius{ToolName: "crm.lookup", ToolVersion: 1, BlastRadius: 2})
	two.HighConsequence = append(two.HighConsequence, HighConsequence{ToolName: "billing.refund", ToolVersion: 2})
	base, _ := signSnapshot(t, s, two)
	if _, err := v.Snapshot(forge(t, s, base)); err != nil {
		t.Fatalf("control: a forged copy of a canonical snapshot: %v", err)
	}
	cases := map[string]func(*Snapshot){
		"delegations out of key order":  func(x *Snapshot) { x.Delegations = []Delegation{x.Delegations[1], x.Delegations[0]} },
		"blast radius out of key order": func(x *Snapshot) { x.BlastRadius = []BlastRadius{x.BlastRadius[1], x.BlastRadius[0]} },
		"high consequence out of key order": func(x *Snapshot) {
			x.HighConsequence = []HighConsequence{x.HighConsequence[1], x.HighConsequence[0]}
		},
		"not_before without microseconds": func(x *Snapshot) {
			x.Delegations = append([]Delegation{}, x.Delegations...)
			x.Delegations[0].NotBefore = "2026-12-06T11:00:00Z"
		},
		"created_at without microseconds": func(x *Snapshot) {
			x.Delegations = append([]Delegation{}, x.Delegations...)
			x.Delegations[0].CreatedAt = "2026-12-06T10:59:59Z"
		},
		"json_schema null": func(x *Snapshot) {
			x.ToolVersions = append([]ToolVersion{}, x.ToolVersions...)
			x.ToolVersions[0].JSONSchema = json.RawMessage("null")
		},
		"built_at with an offset": func(x *Snapshot) { x.BuiltAt = x.BuiltAt.In(time.FixedZone("", 3600)) },
		"tool_versions null":      func(x *Snapshot) { x.ToolVersions = nil },
		"delegations null":        func(x *Snapshot) { x.Delegations = nil },
		"agents null":             func(x *Snapshot) { x.Agents = nil },
		"trust_scores null":       func(x *Snapshot) { x.TrustScores = nil },
		"blast_radius null":       func(x *Snapshot) { x.BlastRadius = nil },
		"high_consequence null":   func(x *Snapshot) { x.HighConsequence = nil },
		"environments null": func(x *Snapshot) {
			x.ToolVersions = append([]ToolVersion{}, x.ToolVersions...)
			x.ToolVersions[0].Environments = nil
		},
		"capabilities null": func(x *Snapshot) {
			x.Delegations = append([]Delegation{}, x.Delegations...)
			x.Delegations[0].Capabilities = nil
		},
		"a delegation's environments null": func(x *Snapshot) {
			x.Delegations = append([]Delegation{}, x.Delegations...)
			x.Delegations[0].Environments = nil
		},
	}
	for name, change := range cases {
		x := base
		change(&x)
		_, err := v.Snapshot(forge(t, s, x))
		wantErr(t, name, err, ErrMalformed)
	}
	// The signer writes an empty list as [], never null, so one content has one form and one content digest.
	empty := Snapshot{TenantID: tenantA, Sequence: 1, BuiltAt: t0}
	_, wire := signSnapshot(t, s, empty)
	if want := `"tool_versions":[],"delegations":[],"agents":[],"trust_scores":[],"blast_radius":[],"high_consequence":[],"policy_version":null,"digest":"`; !bytes.Contains(wire, []byte(want)) {
		t.Errorf("an empty snapshot is not written with empty lists: %s", wire)
	}
	if _, err := v.Snapshot(wire); err != nil {
		t.Errorf("an empty snapshot: %v", err)
	}
	made := empty
	made.ToolVersions, made.Delegations, made.Agents = []ToolVersion{}, []Delegation{}, []Agent{}
	a, errA := ContentDigest(empty)
	b, errB := ContentDigest(made)
	if errA != nil || errB != nil || a != b {
		t.Errorf("nil and empty kinds have different content digests: %s %v, %s %v", a, errA, b, errB)
	}
	bare := fixture(tenantA, 7)
	bare.ToolVersions[0].Environments, bare.Delegations[0].Capabilities, bare.Delegations[0].Environments = nil, nil, nil
	if _, wire = signSnapshot(t, s, bare); bytes.Contains(wire, []byte(`"environments":null`)) || bytes.Contains(wire, []byte(`"capabilities":null`)) {
		t.Errorf("a nil nested list is written null: %s", wire)
	}
	// A zero document time is not a time: the signer refuses it (the zero time is UTC with no nanoseconds).
	unbuilt := fixture(tenantA, 7)
	unbuilt.BuiltAt = time.Time{}
	_, _, err := s.SignSnapshot(unbuilt)
	wantErr(t, "a zero built_at", err, ErrMalformed)
	_, _, err = s.SignHead(Head{TenantID: tenantA, Sequence: 1, SnapshotDigest: zeroHex, TTLSeconds: 30})
	wantErr(t, "a zero issued_at", err, ErrMalformed)
}

// refusesConfig runs build and wants ErrConfig; a panic is a failure, because the point is to refuse at construction.
func refusesConfig(t *testing.T, name string, build func() error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked: %v", name, r)
		}
	}()
	wantErr(t, name, build(), ErrConfig)
}

// TestKeyConstruction: a key built by hand with a nil coordinate, a nil private scalar or a point off the curve is
// ErrConfig at construction, for the verifier and the signer alike, and never a panic at construction or later.
func TestKeyConstruction(t *testing.T) {
	good := newSigner(t, "gov-1").key
	w := Window{TTL: 30 * time.Second, Skew: 5 * time.Second}
	p256 := elliptic.P256()
	points := map[string]ecdsa.PublicKey{
		"nil X":                 {Curve: p256, Y: good.Y},
		"nil Y":                 {Curve: p256, X: good.X},
		"nil X and Y":           {Curve: p256},
		"a point off the curve": {Curve: p256, X: big.NewInt(1), Y: big.NewInt(1)},
	}
	for name, point := range points {
		refusesConfig(t, "verifier, "+name, func() error {
			_, err := NewVerifier(tenantA, map[string]*ecdsa.PublicKey{"gov-1": &point}, w)
			return err
		})
		refusesConfig(t, "signer, "+name, func() error {
			_, err := NewSigner("gov-1", &ecdsa.PrivateKey{PublicKey: point, D: good.D})
			return err
		})
	}
	refusesConfig(t, "signer, nil D", func() error {
		_, err := NewSigner("gov-1", &ecdsa.PrivateKey{PublicKey: good.PublicKey})
		return err
	})
	if _, err := NewSigner("gov-1", good); err != nil {
		t.Errorf("control, a generated key: %v", err)
	}
	if _, err := NewVerifier(tenantA, map[string]*ecdsa.PublicKey{"gov-1": &good.PublicKey}, w); err != nil {
		t.Errorf("control, a generated public key: %v", err)
	}
}

// TestSignerKeyID: a signer's key id is plain, like a keyring's.
func TestSignerKeyID(t *testing.T) {
	key := newSigner(t, "gov-1").key
	for _, id := range []string{"", "gov 1", strings.Repeat("k", 65)} {
		if _, err := NewSigner(id, key); !errors.Is(err, ErrConfig) {
			t.Errorf("signer key id %q: %v", id, err)
		}
	}
}
