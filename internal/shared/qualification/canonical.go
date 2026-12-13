package qualification

// Canonical JSON for the attestation statement. The bytes that are signed and hashed must be
// identical however the statement was built or parsed, so the encoding is fixed here rather than
// left to encoding/json:
//
//   - objects: members in ascending byte order of their keys, no insignificant whitespace;
//   - strings: valid UTF-8 only; '"' and '\' escaped with a backslash; U+0000..U+001F as \u00xx
//     (lowercase hex); everything else literal (no HTML escaping);
//   - timestamps: UTC, exactly six fractional digits, "Z" (2006-01-02T15:04:05.000000Z); a value
//     with sub-microsecond precision is invalid, never rounded;
//   - grader_versions: sorted ascending (the set is order-independent), duplicates invalid.
//
// The signed message is a domain separator followed by the canonical statement, so a signature
// cannot be replayed from the gold-export or intake-manifest keyrings' documents.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	signingDomain   = "ent-harness/qualification-attestation/v1\n"
	timestampLayout = "2006-01-02T15:04:05.000000Z"
)

type member struct {
	key   string
	value string // already-encoded JSON
}

func writeObject(b *bytes.Buffer, members []member) {
	b.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(canonicalString(m.key))
		b.WriteByte(':')
		b.WriteString(m.value)
	}
	b.WriteByte('}')
}

// canonicalString encodes s as a canonical JSON string. Callers validate UTF-8 first.
func canonicalString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func canonicalTime(t time.Time) string { return canonicalString(t.UTC().Format(timestampLayout)) }

func sortedGraders(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}

func envelopeMembers(e EvidenceEnvelopeV1) []member {
	graders := sortedGraders(e.GraderVersions)
	var arr bytes.Buffer
	arr.WriteByte('[')
	for i, g := range graders {
		if i > 0 {
			arr.WriteByte(',')
		}
		arr.WriteString(canonicalString(g))
	}
	arr.WriteByte(']')
	return []member{
		{"attestation_ref", canonicalString(e.AttestationRef)},
		{"benchmark_version_id", canonicalString(e.BenchmarkVersionID)},
		{"config_digest", canonicalString(e.ConfigDigest)},
		{"coverage_mode", canonicalString(e.CoverageMode)},
		{"dataset_version_id", canonicalString(e.DatasetVersionID)},
		{"environment", canonicalString(e.Environment)},
		{"expires_at", canonicalTime(e.ExpiresAt)},
		{"fingerprint", canonicalString(e.Fingerprint)},
		{"grader_versions", arr.String()},
		{"issued_at", canonicalTime(e.IssuedAt)},
		{"issuer", canonicalString(e.Issuer)},
		{"model_digest", canonicalString(e.ModelDigest)},
		{"policy_digest", canonicalString(e.PolicyDigest)},
		{"prompt_digest", canonicalString(e.PromptDigest)},
		{"purpose", canonicalString(e.Purpose)},
		{"rubric_version_id", canonicalString(e.RubricVersionID)},
		{"subject_digest", canonicalString(e.SubjectDigest)},
		{"tool_digest", canonicalString(e.ToolDigest)},
	}
}

// CanonicalEnvelope returns the canonical bytes of a valid envelope.
func CanonicalEnvelope(e EvidenceEnvelopeV1) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	writeObject(&b, envelopeMembers(e))
	return b.Bytes(), nil
}

// CanonicalStatement returns the canonical bytes of a valid statement: the bytes that are
// hashed (statement_sha256) and signed.
func CanonicalStatement(s StatementV1) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	env, err := CanonicalEnvelope(s.Envelope)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	writeObject(&b, []member{
		{"agent_version_id", canonicalString(s.AgentVersionID)},
		{"envelope", string(env)},
		{"qualification_id", canonicalString(s.QualificationID)},
		{"schema", canonicalString(s.Schema)},
		{"state", canonicalString(s.State)},
		{"tenant_id", canonicalString(s.TenantID)},
	})
	return b.Bytes(), nil
}

// Attestation is a signed statement as DEP stores it.
type Attestation struct {
	Statement       []byte // canonical statement bytes
	StatementSHA256 string // hex sha256 of Statement
	KeyID           string
	Signature       string // hex Ed25519 signature over signingDomain + Statement
}

// Sign canonicalizes s and signs it with key. The caller sets Envelope.Fingerprint and
// Envelope.AttestationRef (BuildStatement does); Sign refuses a statement whose fingerprint or
// reference disagrees with its own subject and ids, so DEP can never sign inconsistent evidence.
func Sign(s StatementV1, key ed25519.PrivateKey) (Attestation, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Attestation{}, ErrSigningKey
	}
	canonical, err := CanonicalStatement(s)
	if err != nil {
		return Attestation{}, err
	}
	fp, err := s.Envelope.Subject().Fingerprint()
	if err != nil {
		return Attestation{}, err
	}
	if fp != s.Envelope.Fingerprint || AttestationRef(s.TenantID, s.QualificationID) != s.Envelope.AttestationRef {
		// Signing is also exercised by tests that need deliberately inconsistent evidence; they
		// use signRaw. Production signing never signs it.
		return Attestation{}, fmt.Errorf("fingerprint or attestation_ref disagrees with the statement: %w", ErrInvalidStatement)
	}
	return signRaw(canonical, key), nil
}

func signRaw(canonical []byte, key ed25519.PrivateKey) Attestation {
	sum := sha256.Sum256(canonical)
	sig := ed25519.Sign(key, append([]byte(signingDomain), canonical...))
	return Attestation{Statement: canonical, StatementSHA256: hex.EncodeToString(sum[:]),
		KeyID: KeyID(key.Public().(ed25519.PublicKey)), Signature: hex.EncodeToString(sig)}
}

// BuildStatement completes a statement for signing: it derives the envelope's fingerprint from
// its subject and its attestation reference from the tenant and qualification ids.
func BuildStatement(qualificationID, tenantID, agentVersionID, state string, env EvidenceEnvelopeV1) (StatementV1, error) {
	fp, err := env.Subject().Fingerprint()
	if err != nil {
		return StatementV1{}, err
	}
	env.Fingerprint = fp
	env.AttestationRef = AttestationRef(tenantID, qualificationID)
	env.GraderVersions = sortedGraders(env.GraderVersions)
	env.IssuedAt, env.ExpiresAt = env.IssuedAt.UTC(), env.ExpiresAt.UTC()
	s := StatementV1{Schema: StatementSchema, QualificationID: qualificationID, TenantID: tenantID, AgentVersionID: agentVersionID, State: state, Envelope: env}
	if err = s.Validate(); err != nil {
		return StatementV1{}, err
	}
	return s, nil
}

// VerifySignature verifies sigHex over the canonical statement bytes under ring. An unknown key,
// a malformed signature or a signature that does not verify is ErrUnverifiable; a key whose
// status is revoked is ErrRevoked whether or not the signature verifies.
func VerifySignature(canonical []byte, keyID, sigHex string, ring Keyring) error {
	if !keyIDPattern.MatchString(keyID) || !sigPattern.MatchString(sigHex) {
		return fmt.Errorf("signature or key id malformed: %w", ErrUnverifiable)
	}
	entry, pub, ok := ring.lookup(keyID)
	if !ok {
		return fmt.Errorf("unknown key: %w", ErrUnverifiable)
	}
	if entry.Status == KeyRevoked {
		return fmt.Errorf("signing key revoked: %w", ErrRevoked)
	}
	if entry.Status != KeyActive && entry.Status != KeyRetired {
		return fmt.Errorf("key status: %w", ErrUnverifiable)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || !ed25519.Verify(pub, append([]byte(signingDomain), canonical...), sig) {
		return fmt.Errorf("signature does not verify: %w", ErrUnverifiable)
	}
	return nil
}

// ---- strict parsing

var (
	statementKeys = []string{"agent_version_id", "envelope", "qualification_id", "schema", "state", "tenant_id"}
	envelopeKeys  = []string{"attestation_ref", "benchmark_version_id", "config_digest", "coverage_mode", "dataset_version_id",
		"environment", "expires_at", "fingerprint", "grader_versions", "issued_at", "issuer", "model_digest", "policy_digest",
		"prompt_digest", "purpose", "rubric_version_id", "subject_digest", "tool_digest"}
)

// readMembers reads one JSON object with exactly the given keys: a missing, duplicate or unknown
// key (including one that differs only in case) is an error.
func readMembers(dec *json.Decoder, keys []string) (map[string]json.RawMessage, error) {
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err = dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !slices.Contains(keys, key) {
			return nil, errors.New("unknown key")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate key")
		}
		var value json.RawMessage
		if err = dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if tok, err = dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated object")
	}
	if len(out) != len(keys) {
		return nil, errors.New("missing key")
	}
	return out, nil
}

func decodeString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' || !utf8.Valid(raw) {
		return "", errors.New("not a string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func decodeTime(raw json.RawMessage) (time.Time, error) {
	s, err := decodeString(raw)
	if err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(timestampLayout, s)
	if err != nil || t.Format(timestampLayout) != s {
		return time.Time{}, errors.New("timestamp not canonical")
	}
	return t.UTC(), nil
}

// ParseStatement parses a statement strictly (exact keys at both levels, strings and the one
// string array only, canonical timestamps, no trailing data) and validates it.
func ParseStatement(raw []byte) (StatementV1, error) {
	invalid := func(err error) (StatementV1, error) {
		return StatementV1{}, fmt.Errorf("parse statement: %v: %w", err, ErrInvalidStatement)
	}
	if !utf8.Valid(raw) {
		return invalid(errors.New("invalid utf-8"))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	top, err := readMembers(dec, statementKeys)
	if err != nil {
		return invalid(err)
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return invalid(errors.New("trailing data"))
	}
	var s StatementV1
	for key, into := range map[string]*string{"agent_version_id": &s.AgentVersionID, "qualification_id": &s.QualificationID,
		"schema": &s.Schema, "state": &s.State, "tenant_id": &s.TenantID} {
		if *into, err = decodeString(top[key]); err != nil {
			return invalid(fmt.Errorf("%s: %w", key, err))
		}
	}
	env, err := readMembers(json.NewDecoder(bytes.NewReader(top["envelope"])), envelopeKeys)
	if err != nil {
		return invalid(fmt.Errorf("envelope: %w", err))
	}
	e := &s.Envelope
	for key, into := range map[string]*string{"attestation_ref": &e.AttestationRef, "benchmark_version_id": &e.BenchmarkVersionID,
		"config_digest": &e.ConfigDigest, "coverage_mode": &e.CoverageMode, "dataset_version_id": &e.DatasetVersionID,
		"environment": &e.Environment, "fingerprint": &e.Fingerprint, "issuer": &e.Issuer, "model_digest": &e.ModelDigest,
		"policy_digest": &e.PolicyDigest, "prompt_digest": &e.PromptDigest, "purpose": &e.Purpose,
		"rubric_version_id": &e.RubricVersionID, "subject_digest": &e.SubjectDigest, "tool_digest": &e.ToolDigest} {
		if *into, err = decodeString(env[key]); err != nil {
			return invalid(fmt.Errorf("%s: %w", key, err))
		}
	}
	if e.IssuedAt, err = decodeTime(env["issued_at"]); err != nil {
		return invalid(err)
	}
	if e.ExpiresAt, err = decodeTime(env["expires_at"]); err != nil {
		return invalid(err)
	}
	gdec := json.NewDecoder(bytes.NewReader(env["grader_versions"]))
	if tok, terr := gdec.Token(); terr != nil || tok != json.Delim('[') {
		return invalid(errors.New("grader_versions not an array"))
	}
	for gdec.More() {
		var item json.RawMessage
		if err = gdec.Decode(&item); err != nil {
			return invalid(err)
		}
		g, gerr := decodeString(item)
		if gerr != nil {
			return invalid(gerr)
		}
		e.GraderVersions = append(e.GraderVersions, g)
	}
	if err = s.Validate(); err != nil {
		return StatementV1{}, err
	}
	return s, nil
}
