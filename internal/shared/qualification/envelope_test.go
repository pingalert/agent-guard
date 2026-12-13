package qualification

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"

	"google.golang.org/protobuf/types/known/structpb"
)

var updateGolden = flag.Bool("update-envelope-golden", false, "rewrite testdata/envelope.golden.json")

const (
	tenantID       = "01999999-0000-7000-8000-000000000001"
	otherTenant    = "01999999-0000-7000-8000-000000000002"
	qualificationA = "01999999-0000-7000-8000-00000000f001"
	agentVersion   = "01999999-0000-7000-8000-00000000c001"
	otherVersion   = "01999999-0000-7000-8000-00000000c002"
)

// testSeed is a deterministic, test-only Ed25519 seed derived at run time (: no key-shaped
// literal in source).
func testSeed(label string) ed25519.PrivateKey {
	sum := sha256.Sum256([]byte("ent-harness/test/qualification-attestation/" + label))
	return ed25519.NewKeyFromSeed(sum[:])
}

type keyStatus struct {
	key    ed25519.PrivateKey
	status string
}

func testRing(t *testing.T, keys []keyStatus) Keyring {
	t.Helper()
	ring := Keyring{Schema: KeyringSchema}
	for _, ks := range keys {
		priv, status := ks.key, ks.status
		pub := priv.Public().(ed25519.PublicKey)
		ring.Keys = append(ring.Keys, KeyringKey{KeyID: KeyID(pub), PublicKey: hex.EncodeToString(pub), Status: status})
	}
	sort.Slice(ring.Keys, func(i, j int) bool { return ring.Keys[i].KeyID < ring.Keys[j].KeyID })
	raw, err := json.Marshal(ring)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKeyring(raw)
	if err != nil {
		t.Fatalf("test keyring: %v", err)
	}
	return parsed
}

func digest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func baseSubject() Subject {
	return Subject{SubjectDigest: digest("artifact"), ConfigDigest: digest("config"), ModelDigest: digest("model"),
		PromptDigest: digest("prompt"), ToolDigest: digest("tool"), PolicyDigest: digest("policy")}
}

func baseStatement(t *testing.T) StatementV1 {
	t.Helper()
	subject := baseSubject()
	fp, err := subject.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	return StatementV1{
		Schema: StatementSchema, QualificationID: qualificationA, TenantID: tenantID, AgentVersionID: agentVersion, State: StateQualified,
		Envelope: EvidenceEnvelopeV1{
			SubjectDigest: subject.SubjectDigest, ConfigDigest: subject.ConfigDigest, ModelDigest: subject.ModelDigest,
			PromptDigest: subject.PromptDigest, ToolDigest: subject.ToolDigest, PolicyDigest: subject.PolicyDigest,
			Purpose: "support.triage", Environment: "staging", CoverageMode: CoverageFull,
			BenchmarkVersionID: "01999999-0000-7000-8000-00000000e001", DatasetVersionID: "01999999-0000-7000-8000-00000000d001",
			RubricVersionID: "01999999-0000-7000-8000-00000000b001", GraderVersions: []string{"tool_name_allowlist", "exact_match"},
			Issuer: DefaultIssuer, IssuedAt: time.Date(2026, 10, 1, 0, 0, 0, 123456000, time.UTC),
			ExpiresAt: time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC), AttestationRef: AttestationRef(tenantID, qualificationA), Fingerprint: fp,
		},
	}
}

type goldenFile struct {
	Statement       string `json:"statement"`
	StatementSHA256 string `json:"statement_sha256"`
	Fingerprint     string `json:"fingerprint"`
	AttestationRef  string `json:"attestation_ref"`
	KeyID           string `json:"key_id"`
	Signature       string `json:"signature"`
}

// TestCanonicalizationDigestStability: the canonical statement, its digest, the subject
// fingerprint, the attestation reference and the (deterministic Ed25519) signature are pinned by
// testdata/envelope.golden.json; input order, time zone and a parse/re-encode round trip never
// change a byte. Byte-unstable canonicalization fails here.
func TestCanonicalizationDigestStability(t *testing.T) {
	st := baseStatement(t)
	key := testSeed("golden")
	att, err := Sign(st, key)
	if err != nil {
		t.Fatal(err)
	}
	got := goldenFile{Statement: string(att.Statement), StatementSHA256: att.StatementSHA256, Fingerprint: st.Envelope.Fingerprint,
		AttestationRef: st.Envelope.AttestationRef, KeyID: att.KeyID, Signature: att.Signature}
	raw, _ := json.MarshalIndent(got, "", "  ")
	raw = append(raw, '\n')
	if *updateGolden {
		if err := os.WriteFile("testdata/envelope.golden.json", raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/envelope.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("golden drift:\n got %s\nwant %s", raw, want)
	}
	// The canonical form is compact, sorted, UTC microsecond, graders sorted.
	if !strings.Contains(got.Statement, `"grader_versions":["exact_match","tool_name_allowlist"]`) ||
		!strings.Contains(got.Statement, `"issued_at":"2026-10-01T00:00:00.123456Z"`) || strings.ContainsAny(got.Statement, " \n\t") {
		t.Fatalf("canonical form: %s", got.Statement)
	}
	keys := regexp.MustCompile(`"([a-z_]+)":`).FindAllStringSubmatch(got.Statement, -1)
	if len(keys) != 24 {
		t.Fatalf("statement carries %d keys, want 24 (6 statement + 18 envelope)", len(keys))
	}
	// Stability: reordered graders, another time zone, repeated runs and a round trip.
	for i := 0; i < 50; i++ {
		alt := baseStatement(t)
		alt.Envelope.GraderVersions = []string{"exact_match", "tool_name_allowlist"}
		loc := time.FixedZone("x", 5*3600+1800)
		alt.Envelope.IssuedAt = alt.Envelope.IssuedAt.In(loc)
		alt.Envelope.ExpiresAt = alt.Envelope.ExpiresAt.In(loc)
		c, err := CanonicalStatement(alt)
		if err != nil || !bytes.Equal(c, att.Statement) {
			t.Fatalf("run %d: canonical changed: %v\n%s", i, err, c)
		}
	}
	parsed, err := ParseStatement(att.Statement)
	if err != nil {
		t.Fatal(err)
	}
	again, err := CanonicalStatement(parsed)
	if err != nil || !bytes.Equal(again, att.Statement) {
		t.Fatalf("round trip changed bytes: %v\n%s", err, again)
	}
	if sum := sha256.Sum256(att.Statement); hex.EncodeToString(sum[:]) != att.StatementSHA256 {
		t.Fatal("statement_sha256 is not the digest of the canonical bytes")
	}
	// Fingerprint covers exactly the six subject digests, independent of everything else.
	other := baseStatement(t)
	other.Envelope.Purpose, other.Envelope.Environment = "other", "local"
	if fp, _ := other.Envelope.Subject().Fingerprint(); fp != got.Fingerprint {
		t.Fatal("fingerprint depends on non-subject fields")
	}
	// Strings are escaped canonically (no HTML escaping, control characters as \u00XX).
	enc := canonicalString("a<b>&\"\\\x01é")
	if enc != `"a<b>&\"\\\u0001é"` {
		t.Fatalf("string escape = %s", enc)
	}
}

// TestChangedInputInvalidatesEvidence: every envelope or statement field participates in the
// signed canonical bytes, so changing any one of them makes the stored signature fail; changing
// a subject digest also changes the fingerprint.
func TestChangedInputInvalidatesEvidence(t *testing.T) {
	key := testSeed("changed")
	ring := testRing(t, []keyStatus{{key, KeyActive}})
	base := baseStatement(t)
	att, err := Sign(base, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifySignature(att.Statement, att.KeyID, att.Signature, ring); err != nil {
		t.Fatalf("baseline does not verify: %v", err)
	}
	later := base.Envelope.ExpiresAt.Add(time.Hour)
	mutations := map[string]func(*StatementV1){
		"qualification_id":     func(s *StatementV1) { s.QualificationID = "01999999-0000-7000-8000-00000000f0ff" },
		"tenant_id":            func(s *StatementV1) { s.TenantID = otherTenant },
		"agent_version_id":     func(s *StatementV1) { s.AgentVersionID = otherVersion },
		"state":                func(s *StatementV1) { s.State = StateBlocked },
		"subject_digest":       func(s *StatementV1) { s.Envelope.SubjectDigest = digest("artifact2") },
		"config_digest":        func(s *StatementV1) { s.Envelope.ConfigDigest = digest("config2") },
		"model_digest":         func(s *StatementV1) { s.Envelope.ModelDigest = digest("model2") },
		"prompt_digest":        func(s *StatementV1) { s.Envelope.PromptDigest = digest("prompt2") },
		"tool_digest":          func(s *StatementV1) { s.Envelope.ToolDigest = digest("tool2") },
		"policy_digest":        func(s *StatementV1) { s.Envelope.PolicyDigest = digest("policy2") },
		"purpose":              func(s *StatementV1) { s.Envelope.Purpose = "support.refund" },
		"environment":          func(s *StatementV1) { s.Envelope.Environment = "prod-saas" },
		"coverage_mode":        func(s *StatementV1) { s.Envelope.CoverageMode = CoveragePartial },
		"benchmark_version_id": func(s *StatementV1) { s.Envelope.BenchmarkVersionID = "01999999-0000-7000-8000-00000000e0ff" },
		"dataset_version_id":   func(s *StatementV1) { s.Envelope.DatasetVersionID = "01999999-0000-7000-8000-00000000d0ff" },
		"rubric_version_id":    func(s *StatementV1) { s.Envelope.RubricVersionID = "01999999-0000-7000-8000-00000000b0ff" },
		"grader_versions":      func(s *StatementV1) { s.Envelope.GraderVersions = []string{"exact_match"} },
		"issuer":               func(s *StatementV1) { s.Envelope.Issuer = "urn:pingalert:agentguard:dep:other" },
		"issued_at":            func(s *StatementV1) { s.Envelope.IssuedAt = s.Envelope.IssuedAt.Add(time.Microsecond) },
		"expires_at":           func(s *StatementV1) { s.Envelope.ExpiresAt = later },
		"attestation_ref":      func(s *StatementV1) { s.Envelope.AttestationRef = AttestationRef(tenantID, otherVersion) },
		"fingerprint":          func(s *StatementV1) { s.Envelope.Fingerprint = digest("fp2") },
	}
	if len(mutations) != 22 {
		t.Fatalf("%d mutations, want one per statement and envelope field (22)", len(mutations))
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := baseStatement(t)
			mutate(&changed)
			c, err := CanonicalStatement(changed)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(c, att.Statement) {
				t.Fatal("field does not reach the canonical bytes")
			}
			if err := VerifySignature(c, att.KeyID, att.Signature, ring); !errors.Is(err, ErrUnverifiable) {
				t.Fatalf("changed %s still verifies: %v", name, err)
			}
			fp, _ := changed.Envelope.Subject().Fingerprint()
			subjectField := strings.HasSuffix(name, "_digest")
			if subjectField == (fp == base.Envelope.Fingerprint) {
				t.Fatalf("fingerprint change for %s = %v, want %v", name, fp != base.Envelope.Fingerprint, subjectField)
			}
		})
	}
	// The client classifies a changed subject as a fingerprint mismatch.
	srv := newEvidenceServer(t, key)
	resp := srv.response(t, base, true, false)
	client := newTestClient(t, srv, ring)
	want := expectationFor(base)
	want.Fingerprint, _ = Subject{SubjectDigest: digest("artifact2"), ConfigDigest: base.Envelope.ConfigDigest, ModelDigest: base.Envelope.ModelDigest,
		PromptDigest: base.Envelope.PromptDigest, ToolDigest: base.Envelope.ToolDigest, PolicyDigest: base.Envelope.PolicyDigest}.Fingerprint()
	if _, err := client.Check(resp, qualificationA, want); !errors.Is(err, ErrFingerprintMismatch) || !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("changed subject = %v, want fingerprint mismatch", err)
	}
	// Tampering with the served statement after signing is unverifiable.
	tampered := bytes.Replace(resp, []byte(`"support.triage"`), []byte(`"support.refund"`), 1)
	tw := expectationFor(base)
	tw.Purpose = "support.refund"
	if _, err := client.Check(tampered, qualificationA, tw); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("tampered statement = %v, want unverifiable", err)
	}
}

// TestRevokedOrExpiredNotCurrent: a revoked attestation, a statement signed by a revoked key, an
// expired envelope and a superseded (not current) qualification are never current evidence; the
// same evidence verifies before each change.
func TestRevokedOrExpiredNotCurrent(t *testing.T) {
	key := testSeed("revoke")
	st := baseStatement(t)
	srv := newEvidenceServer(t, key)
	ring := testRing(t, []keyStatus{{key, KeyActive}})
	client := newTestClient(t, srv, ring)
	want := expectationFor(st)
	valid := srv.response(t, st, true, false)
	ev, err := client.Check(valid, qualificationA, want)
	if err != nil || ev.State != StateQualified || ev.QualificationID != qualificationA || ev.KeyID != KeyID(key.Public().(ed25519.PublicKey)) {
		t.Fatalf("valid evidence: %+v %v", ev, err)
	}
	if _, err = client.Check(srv.response(t, st, true, true), qualificationA, want); !errors.Is(err, ErrRevoked) || !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("revoked attestation = %v", err)
	}
	revokedRing := testRing(t, []keyStatus{{key, KeyRevoked}, {testSeed("next"), KeyActive}})
	if _, err = newTestClient(t, srv, revokedRing).Check(valid, qualificationA, want); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key = %v", err)
	}
	retiredRing := testRing(t, []keyStatus{{key, KeyRetired}, {testSeed("next"), KeyActive}})
	if _, err = newTestClient(t, srv, retiredRing).Check(valid, qualificationA, want); err != nil {
		t.Fatalf("retired key must still verify (rotation): %v", err)
	}
	expiredClock := newTestClient(t, srv, ring)
	expiredClock.now = func() time.Time { return st.Envelope.ExpiresAt }
	if _, err = expiredClock.Check(valid, qualificationA, want); !errors.Is(err, ErrExpired) || !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("expired evidence = %v", err)
	}
	if _, err = client.Check(srv.response(t, st, false, false), qualificationA, want); !errors.Is(err, ErrStale) {
		t.Fatalf("superseded evidence = %v", err)
	}
	aged := newTestClient(t, srv, ring)
	aged.maxAge = time.Hour
	aged.now = func() time.Time { return st.Envelope.IssuedAt.Add(2 * time.Hour) }
	if _, err = aged.Check(valid, qualificationA, want); !errors.Is(err, ErrStale) {
		t.Fatalf("evidence older than MaxAge = %v", err)
	}
}

// TestClientRejectionMatrix covers every remaining fail-closed branch of Check.
func TestClientRejectionMatrix(t *testing.T) {
	key := testSeed("matrix")
	st := baseStatement(t)
	srv := newEvidenceServer(t, key)
	ring := testRing(t, []keyStatus{{key, KeyActive}})
	client := newTestClient(t, srv, ring)
	want := expectationFor(st)
	valid := srv.response(t, st, true, false)
	unknownRing := testRing(t, []keyStatus{{testSeed("unknown"), KeyActive}})
	cases := []struct {
		name string
		body []byte
		id   string
		want func(Expectation) Expectation
		ring *Keyring
		err  error
	}{
		{name: "unknown key", body: valid, ring: &unknownRing, err: ErrUnverifiable},
		{name: "bad signature", body: bytes.Replace(valid, []byte(`"signature":"`), []byte(`"signature":"00`), 1), err: ErrUnverifiable},
		{name: "other qualification id", body: valid, id: "01999999-0000-7000-8000-00000000f0aa", err: ErrUnverifiable},
		{name: "other tenant", body: valid, want: func(e Expectation) Expectation { e.TenantID = otherTenant; return e }, err: ErrUnverifiable},
		{name: "other agent version", body: valid, want: func(e Expectation) Expectation { e.AgentVersionID = otherVersion; return e }, err: ErrFingerprintMismatch},
		{name: "purpose", body: valid, want: func(e Expectation) Expectation { e.Purpose = "support.refund"; return e }, err: ErrScopeMismatch},
		{name: "environment", body: valid, want: func(e Expectation) Expectation { e.Environment = "prod-saas"; return e }, err: ErrScopeMismatch},
		{name: "coverage", body: valid, want: func(e Expectation) Expectation { e.CoverageMode = CoveragePartial; return e }, err: ErrScopeMismatch},
		{name: "not json", body: []byte(`{`), err: ErrUnverifiable},
		{name: "duplicate key", body: bytes.Replace(valid, []byte(`{"qualification_id"`), []byte(`{"current":true,"qualification_id"`), 1), err: ErrUnverifiable},
		{name: "case variant key", body: bytes.Replace(valid, []byte(`"current":`), []byte(`"Current":`), 1), err: ErrUnverifiable},
		{name: "unknown statement key", body: bytes.Replace(valid, []byte(`"schema":`), []byte(`"extra":"x","schema":`), 1), err: ErrUnverifiable},
		{name: "wrong algorithm", body: bytes.Replace(valid, []byte(`"algorithm":"ed25519"`), []byte(`"algorithm":"rsa"`), 1), err: ErrUnverifiable},
		{name: "null revoked", body: bytes.Replace(valid, []byte(`"revoked":false`), []byte(`"revoked":null`), 1), err: ErrUnverifiable},
		{name: "trailing data", body: append(append([]byte{}, valid...), []byte(`{}`)...), err: ErrUnverifiable},
	}
	// A statement whose stored fingerprint disagrees with its own subject is a mismatch even when
	// it is validly signed.
	bad := baseStatement(t)
	bad.Envelope.Fingerprint = digest("not-the-subject")
	cases = append(cases, struct {
		name string
		body []byte
		id   string
		want func(Expectation) Expectation
		ring *Keyring
		err  error
	}{name: "self-inconsistent fingerprint", body: srv.response(t, bad, true, false), want: func(e Expectation) Expectation { e.Fingerprint = bad.Envelope.Fingerprint; return e }, err: ErrFingerprintMismatch})
	wrongRef := baseStatement(t)
	wrongRef.Envelope.AttestationRef = AttestationRef(otherTenant, qualificationA)
	cases = append(cases, struct {
		name string
		body []byte
		id   string
		want func(Expectation) Expectation
		ring *Keyring
		err  error
	}{name: "foreign attestation_ref", body: srv.response(t, wrongRef, true, false), err: ErrUnverifiable})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := client
			if tc.ring != nil {
				c = newTestClient(t, srv, *tc.ring)
			}
			if tc.want == nil && tc.ring == nil && tc.id == "" && bytes.Equal(tc.body, valid) {
				t.Fatal("body mutation not applied")
			}
			id := qualificationA
			if tc.id != "" {
				id = tc.id
			}
			w := want
			if tc.want != nil {
				w = tc.want(want)
			}
			if _, err := c.Check(tc.body, id, w); !errors.Is(err, tc.err) || !errors.Is(err, ErrNotCurrent) {
				t.Fatalf("= %v, want %v", err, tc.err)
			}
		})
	}
	// An expectation the consumer cannot state fails closed before any request.
	if _, err := client.Verify(context.Background(), qualificationA, Expectation{}); !errors.Is(err, ErrInvalid) || srv.hits() != 0 {
		t.Fatalf("empty expectation = %v after %d requests", err, srv.hits())
	}
}

// TestClientOverHTTP drives Verify and VerifyEvent through a public HTTP server: status codes
// map to missing (404) or unavailable (5xx, transport), credentials come only from Authorize, and
// an event without attestation_ref is never current.
func TestClientOverHTTP(t *testing.T) {
	key := testSeed("http")
	st := baseStatement(t)
	srv := newEvidenceServer(t, key)
	ring := testRing(t, []keyStatus{{key, KeyActive}})
	client := newTestClient(t, srv, ring)
	want := expectationFor(st)
	srv.set(qualificationA, http.StatusOK, srv.response(t, st, true, false))
	ev, err := client.Verify(context.Background(), qualificationA, want)
	if err != nil || ev.State != StateQualified {
		t.Fatalf("verify: %+v %v", ev, err)
	}
	if got := srv.lastPath(); got != "/v1/qualifications/"+qualificationA+"/attestation" || srv.lastAuth() != "Bearer test-credential" {
		t.Fatalf("request = %s auth %q", got, srv.lastAuth())
	}
	event := qualifiedEvent(st)
	if _, err = client.VerifyEvent(context.Background(), event, want); err != nil {
		t.Fatalf("verify event: %v", err)
	}
	noRef := qualifiedEvent(st)
	delete(noRef.Data.Fields, "attestation_ref")
	if _, err = client.VerifyEvent(context.Background(), noRef, want); !errors.Is(err, ErrMissing) {
		t.Fatalf("event without attestation_ref = %v", err)
	}
	otherRef := qualifiedEvent(st)
	otherRef.Data.Fields["attestation_ref"] = structpb.NewStringValue(AttestationRef(tenantID, otherVersion))
	if _, err = client.VerifyEvent(context.Background(), otherRef, want); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("event with another attestation_ref = %v", err)
	}
	blockedType := qualifiedEvent(st)
	blockedType.Type = EventBlocked
	if _, err = client.VerifyEvent(context.Background(), blockedType, want); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("event type disagreeing with the attested state = %v", err)
	}
	expired := qualifiedEvent(st)
	expired.Type = "agent.version.expired"
	if _, err = client.VerifyEvent(context.Background(), expired, want); !errors.Is(err, ErrMissing) {
		t.Fatalf("expired event = %v", err)
	}
	foreign := qualifiedEvent(st)
	foreign.Tenantid = otherTenant
	if _, err = client.VerifyEvent(context.Background(), foreign, want); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("foreign-tenant event = %v", err)
	}
	srv.set(qualificationA, http.StatusNotFound, []byte(`{"code":"ERROR_CODE_V1_NOT_FOUND"}`))
	if _, err = client.Verify(context.Background(), qualificationA, want); !errors.Is(err, ErrMissing) {
		t.Fatalf("404 = %v", err)
	}
	srv.set(qualificationA, http.StatusServiceUnavailable, nil)
	if _, err = client.Verify(context.Background(), qualificationA, want); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotCurrent) {
		t.Fatalf("503 = %v", err)
	}
	noAuth := newTestClient(t, srv, ring)
	noAuth.authorize = nil
	before := srv.hits()
	if _, err = noAuth.Verify(context.Background(), qualificationA, want); !errors.Is(err, ErrUnavailable) || srv.hits() != before {
		t.Fatalf("no Authorize = %v (%d requests)", err, srv.hits()-before)
	}
	if _, err = client.Verify(context.Background(), "../../admin", want); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-canonical id = %v", err)
	}
	for _, base := range []string{"ftp://x", "http://user:pw@h", "http://h/?q=1", "", "http://h/#f"} {
		if _, err := NewClient(Config{BaseURL: base, Keyring: ring, Authorize: bearer}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("base %q accepted: %v", base, err)
		}
	}
	if _, err := NewClient(Config{BaseURL: srv.URL, Authorize: bearer}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty keyring accepted: %v", err)
	}
}

// TestKeyringStrict pins the keyring contract: canonical bytes only, key ids derived from the
// public key, sorted unique ids, closed statuses and exactly one active key.
func TestKeyringStrict(t *testing.T) {
	a, b := testSeed("ring-a"), testSeed("ring-b")
	ring := testRing(t, []keyStatus{{a, KeyActive}, {b, KeyRetired}})
	raw, _ := json.Marshal(ring)
	if _, err := ParseKeyring(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKeyring(append(append([]byte{}, raw...), '\n')); err != nil {
		t.Fatalf("one trailing newline must be accepted: %v", err)
	}
	for name, mutant := range map[string]string{
		"spacing":       strings.Replace(string(raw), `{"keys"`, `{ "keys"`, 1),
		"unknown field": strings.Replace(string(raw), `"schema"`, `"x":1,"schema"`, 1),
		"schema":        strings.Replace(string(raw), KeyringSchema, "intake-manifest-keyring.v1", 1),
		"status":        strings.Replace(string(raw), `"retired"`, `"disabled"`, 1),
		"two active":    strings.Replace(string(raw), `"retired"`, `"active"`, 1),
		"key id":        strings.Replace(string(raw), ring.Keys[0].KeyID, "ed25519:"+strings.Repeat("0", 32), 1),
		"empty":         `{"keys":[],"schema":"` + KeyringSchema + `"}`,
	} {
		if _, err := ParseKeyring([]byte(mutant)); !errors.Is(err, ErrKeyring) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	seed := sha256.Sum256([]byte("seed"))
	priv, err := ParseSeed([]byte(hex.EncodeToString(seed[:])))
	if err != nil || !bytes.Equal(priv.Seed(), seed[:]) {
		t.Fatalf("hex seed: %v", err)
	}
	if _, err = ParseSeed([]byte("short")); !errors.Is(err, ErrSigningKey) {
		t.Fatalf("short seed = %v", err)
	}
	if _, err = ring.SigningKey(b); !errors.Is(err, ErrSigningKey) {
		t.Fatalf("retired key signs: %v", err)
	}
	if _, err = ring.SigningKey(a); err != nil {
		t.Fatalf("active key: %v", err)
	}
}

// TestStatementValidation rejects every malformed field before signing.
func TestStatementValidation(t *testing.T) {
	key := testSeed("validate")
	for name, mutate := range map[string]func(*StatementV1){
		"schema":           func(s *StatementV1) { s.Schema = "v2" },
		"state expired":    func(s *StatementV1) { s.State = "EXPIRED" },
		"tenant uuid4":     func(s *StatementV1) { s.TenantID = "01999999-0000-4000-8000-000000000001" },
		"digest upper":     func(s *StatementV1) { s.Envelope.ModelDigest = strings.ToUpper(s.Envelope.ModelDigest) },
		"digest algorithm": func(s *StatementV1) { s.Envelope.ToolDigest = "md5:abc" },
		"purpose":          func(s *StatementV1) { s.Envelope.Purpose = "Support Triage" },
		"environment prod": func(s *StatementV1) { s.Envelope.Environment = "prod" },
		"coverage":         func(s *StatementV1) { s.Envelope.CoverageMode = "most" },
		"grader dup":       func(s *StatementV1) { s.Envelope.GraderVersions = []string{"exact_match", "exact_match"} },
		"grader empty":     func(s *StatementV1) { s.Envelope.GraderVersions = nil },
		"grader shape":     func(s *StatementV1) { s.Envelope.GraderVersions = []string{"Exact Match"} },
		"issuer":           func(s *StatementV1) { s.Envelope.Issuer = "https://issuer" },
		"window":           func(s *StatementV1) { s.Envelope.ExpiresAt = s.Envelope.IssuedAt },
		"nanoseconds":      func(s *StatementV1) { s.Envelope.IssuedAt = s.Envelope.IssuedAt.Add(time.Nanosecond) },
		"zero time":        func(s *StatementV1) { s.Envelope.IssuedAt = time.Time{} },
		"ref":              func(s *StatementV1) { s.Envelope.AttestationRef = "urn:x" },
		"fingerprint":      func(s *StatementV1) { s.Envelope.Fingerprint = "sha256:abc" },
	} {
		st := baseStatement(t)
		mutate(&st)
		if _, err := Sign(st, key); !errors.Is(err, ErrInvalidStatement) {
			t.Fatalf("%s: Sign = %v", name, err)
		}
		if _, err := CanonicalStatement(st); !errors.Is(err, ErrInvalidStatement) {
			t.Fatalf("%s: Canonical = %v", name, err)
		}
	}
	if _, err := Sign(baseStatement(t), nil); !errors.Is(err, ErrSigningKey) {
		t.Fatalf("nil key = %v", err)
	}
}

// TestProtoMatchesEnvelope keeps proto/platform/v1/qualification.proto and the Go wire types in
// step: the same snake_case fields, in the same order, for EvidenceEnvelopeV1 and
// QualificationAttestationStatementV1.
func TestProtoMatchesEnvelope(t *testing.T) {
	raw, err := os.ReadFile("../../../proto/platform/v1/qualification.proto")
	if err != nil {
		t.Fatal(err)
	}
	for message, typ := range map[string]reflect.Type{
		"EvidenceEnvelopeV1":                  reflect.TypeOf(EvidenceEnvelopeV1{}),
		"QualificationAttestationStatementV1": reflect.TypeOf(StatementV1{}),
	} {
		block := regexp.MustCompile(`(?s)message ` + message + ` \{(.*?)\n\}`).FindStringSubmatch(string(raw))
		if block == nil {
			t.Fatalf("message %s missing", message)
		}
		var protoFields []string
		for i, m := range regexp.MustCompile(`(?m)^\s+(?:repeated )?[\w.]+ (\w+) = (\d+);`).FindAllStringSubmatch(block[1], -1) {
			if n, _ := strconv.Atoi(m[2]); n != i+1 {
				t.Fatalf("%s.%s numbered %d, want %d", message, m[1], n, i+1)
			}
			protoFields = append(protoFields, m[1])
		}
		var goFields []string
		for i := 0; i < typ.NumField(); i++ {
			goFields = append(goFields, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
		}
		if !reflect.DeepEqual(protoFields, goFields) {
			t.Fatalf("%s: proto %v != go %v", message, protoFields, goFields)
		}
	}
}

// TestNoDEPTableAccess: the public client package imports no database driver, no SQL package and
// no module internals (it can only reach DEP through public HTTP and events).
func TestNoDEPTableAccess(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if forbiddenImport(path) {
				t.Fatalf("%s imports %s", e.Name(), path)
			}
		}
		checked++
	}
	if checked != 3 {
		t.Fatalf("checked %d production files, want 3", checked)
	}
}

func forbiddenImport(path string) bool {
	return path == "database/sql" || strings.HasPrefix(path, "database/sql/") || strings.HasPrefix(path, "github.com/lib/pq") ||
		strings.HasPrefix(path, "github.com/jackc/") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/modules") ||
		strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/exec") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/adapters")
}

// ---- test server and helpers

type evidenceServer struct {
	*httptest.Server
	t    *testing.T
	key  ed25519.PrivateKey
	mu   chan struct{}
	resp map[string]struct {
		status int
		body   []byte
	}
	n    int
	path string
	auth string
}

func newEvidenceServer(t *testing.T, key ed25519.PrivateKey) *evidenceServer {
	s := &evidenceServer{t: t, key: key, mu: make(chan struct{}, 1), resp: map[string]struct {
		status int
		body   []byte
	}{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu <- struct{}{}
		s.n++
		s.path, s.auth = r.URL.Path, r.Header.Get("Authorization")
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/qualifications/"), "/attestation")
		entry, ok := s.resp[id]
		<-s.mu
		if r.Method != http.MethodGet || !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(entry.status)
		_, _ = w.Write(entry.body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *evidenceServer) set(id string, status int, body []byte) {
	s.mu <- struct{}{}
	s.resp[id] = struct {
		status int
		body   []byte
	}{status, body}
	<-s.mu
}

func (s *evidenceServer) hits() int { s.mu <- struct{}{}; defer func() { <-s.mu }(); return s.n }
func (s *evidenceServer) lastPath() string {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.path
}
func (s *evidenceServer) lastAuth() string {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.auth
}

// response is the public GET /v1/qualifications/{id}/attestation body DEP serves.
func (s *evidenceServer) response(t *testing.T, st StatementV1, current, revoked bool) []byte {
	t.Helper()
	// Signed raw so the matrix can also serve validly signed but self-inconsistent statements
	// (production Sign refuses to sign those).
	canonical, err := CanonicalStatement(st)
	if err != nil {
		t.Fatal(err)
	}
	att := signRaw(canonical, s.key)
	resp := AttestationResponseV1{QualificationID: st.QualificationID, Statement: json.RawMessage(att.Statement), Algorithm: Algorithm,
		KeyID: att.KeyID, Signature: att.Signature, Current: current, Revoked: revoked}
	if revoked {
		at := st.Envelope.IssuedAt.Add(time.Hour)
		resp.RevokedAt = &at
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func bearer(_ context.Context, r *http.Request) error {
	r.Header.Set("Authorization", "Bearer test-credential")
	return nil
}

func newTestClient(t *testing.T, srv *evidenceServer, ring Keyring) *Client {
	t.Helper()
	c, err := NewClient(Config{BaseURL: srv.URL, HTTPClient: srv.Client(), Authorize: bearer, Keyring: ring,
		Now: func() time.Time { return time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func expectationFor(st StatementV1) Expectation {
	return Expectation{TenantID: st.TenantID, AgentVersionID: st.AgentVersionID, Fingerprint: st.Envelope.Fingerprint,
		Purpose: st.Envelope.Purpose, Environment: st.Envelope.Environment, CoverageMode: st.Envelope.CoverageMode}
}

// qualifiedEvent is the agent.version.qualified CloudEvent DEP writes for st (data values are
// strings; identifiers travel in the subject because P0 redaction rewrites UUIDs in data).
func qualifiedEvent(st StatementV1) *platformv1.PlatformCloudEventV1 {
	data, _ := structpb.NewStruct(map[string]any{"state": st.State, "attestation_ref": st.Envelope.AttestationRef, "scores_digest": digest("scores")})
	return &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: "01999999-0000-7000-8000-0000000e0001", Source: "urn:ent-harness:dep:qualification",
		Type: EventQualified, Subject: "agent-version/" + st.AgentVersionID + "/qualification/" + st.QualificationID,
		Time: st.Envelope.IssuedAt.Format(time.RFC3339Nano), Datacontenttype: "application/json", Tenantid: st.TenantID, Data: data}
}
