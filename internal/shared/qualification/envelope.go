// Package qualification is the public Qualification evidence contract.
//
// A Qualification is an evidence envelope, not a mutable badge. DEP (the only writer) attests
// every QUALIFIED or BLOCKED qualification row with an EvidenceEnvelopeV1: the subject's
// artifact, config, model, prompt, tool and policy digests, the purpose, environment and
// coverage mode it was evaluated for, the benchmark, dataset, rubric and grader versions that
// produced it, the issuer, the issue/expiry window, an attestation reference and the subject
// fingerprint. The envelope is wrapped in a QualificationAttestationStatementV1 (which binds the
// qualification id, tenant, agent version and state), canonicalized (canonical.go) and signed
// with Ed25519 under a key from the SecretProvider.
//
// Consumers verify evidence with Client (client.go) from public HTTP and events only: this
// package imports no SQL package, no driver and no module internals, so it can never read DEP
// tables. Revoked, expired, stale, unverifiable and fingerprint-mismatched evidence is never
// current; every such outcome is an error wrapping ErrNotCurrent, and the consumer fails closed.
package qualification

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"
)

// Wire constants.
const (
	// StatementSchema is the only signed statement schema.
	StatementSchema = "qualification-attestation.v1"
	// KeyringSchema is the only verification keyring schema.
	KeyringSchema = "qualification-attestation-keyring.v1"
	// Algorithm is the only signature algorithm.
	Algorithm = "ed25519"
	// DefaultIssuer is DEP's attestation issuer.
	DefaultIssuer = "urn:ent-harness:dep:qualification"
	// AttestationRefPrefix prefixes every attestation reference.
	AttestationRefPrefix = "urn:ent-harness:dep:attestation:"
	// MaxKeyringKeys bounds the keyring.
	MaxKeyringKeys = 16
	// MaxGraders bounds grader_versions (the benchmark registry's grader bound).
	MaxGraders = 32
)

// Attested states: only QUALIFIED and BLOCKED rows are attested (EXPIRED rows supersede an
// attested head and carry no evidence of their own).
const (
	StateQualified = "QUALIFIED"
	StateBlocked   = "BLOCKED"
)

// Events that carry attestation_ref.
const (
	EventQualified = "agent.version.qualified"
	EventBlocked   = "agent.version.blocked"
)

// Coverage modes. full: every declared record of the evaluation run was scored by every pinned
// grader and none was quarantined; partial: anything less.
const (
	CoverageFull    = "full"
	CoveragePartial = "partial"
)

// Keyring key statuses: active signs and verifies; retired verifies only (rotation); revoked
// never verifies, and evidence signed by it is revoked.
const (
	KeyActive  = "active"
	KeyRetired = "retired"
	KeyRevoked = "revoked"
)

// Environments are the canonical topology names (the AGP run-start set); legacy "prod" is not
// accepted.
var Environments = []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"}

var (
	// ErrInvalidStatement is any statement or envelope that is not well formed.
	ErrInvalidStatement = errors.New("qualification attestation statement invalid")
	// ErrKeyring is any keyring that cannot be parsed or is not canonical.
	ErrKeyring = errors.New("qualification attestation keyring invalid or unavailable")
	// ErrSigningKey is any signing seed that cannot be parsed or is not the keyring's single
	// active key.
	ErrSigningKey = errors.New("qualification attestation signing key unavailable")
)

var (
	digestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	uuidV7Pattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	purposePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	graderPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}(@[A-Za-z0-9._+-]{1,64})?$`)
	issuerPattern  = regexp.MustCompile(`^urn:[a-z0-9][a-z0-9-]{0,31}(:[a-z0-9][a-z0-9._-]{0,63}){1,8}$`)
	refPattern     = regexp.MustCompile(`^urn:ent-harness:dep:attestation:[0-9a-f]{64}$`)
	keyIDPattern   = regexp.MustCompile(`^ed25519:[0-9a-f]{32}$`)
	pubKeyPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sigPattern     = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

// Subject is what was qualified: the agent version's artifact and config digests and the
// digests of the model, prompt, tool and policy configuration it was evaluated with.
type Subject struct {
	SubjectDigest string `json:"subject_digest"`
	ConfigDigest  string `json:"config_digest"`
	ModelDigest   string `json:"model_digest"`
	PromptDigest  string `json:"prompt_digest"`
	ToolDigest    string `json:"tool_digest"`
	PolicyDigest  string `json:"policy_digest"`
}

// Validate requires six "sha256:" + 64 lowercase hex digests.
func (s Subject) Validate() error {
	for _, d := range []string{s.SubjectDigest, s.ConfigDigest, s.ModelDigest, s.PromptDigest, s.ToolDigest, s.PolicyDigest} {
		if !digestPattern.MatchString(d) {
			return fmt.Errorf("subject digest: %w", ErrInvalidStatement)
		}
	}
	return nil
}

// Fingerprint is the subject fingerprint a consumer recomputes from the agent version it is
// about to run: sha256 over a domain-separated canonical object of exactly the six digests.
func (s Subject) Fingerprint() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var b bytes.Buffer
	b.WriteString("ent-harness/qualification-subject/v1\n")
	writeObject(&b, []member{
		{"config_digest", canonicalString(s.ConfigDigest)},
		{"model_digest", canonicalString(s.ModelDigest)},
		{"policy_digest", canonicalString(s.PolicyDigest)},
		{"prompt_digest", canonicalString(s.PromptDigest)},
		{"subject_digest", canonicalString(s.SubjectDigest)},
		{"tool_digest", canonicalString(s.ToolDigest)},
	})
	sum := sha256.Sum256(b.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// EvidenceEnvelopeV1 is the canonical evidence envelope (spec field set and order;
// proto/platform/v1/qualification.proto mirrors it).
type EvidenceEnvelopeV1 struct {
	SubjectDigest      string    `json:"subject_digest"`
	ConfigDigest       string    `json:"config_digest"`
	ModelDigest        string    `json:"model_digest"`
	PromptDigest       string    `json:"prompt_digest"`
	ToolDigest         string    `json:"tool_digest"`
	PolicyDigest       string    `json:"policy_digest"`
	Purpose            string    `json:"purpose"`
	Environment        string    `json:"environment"`
	CoverageMode       string    `json:"coverage_mode"`
	BenchmarkVersionID string    `json:"benchmark_version_id"`
	DatasetVersionID   string    `json:"dataset_version_id"`
	RubricVersionID    string    `json:"rubric_version_id"`
	GraderVersions     []string  `json:"grader_versions"`
	Issuer             string    `json:"issuer"`
	IssuedAt           time.Time `json:"issued_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	AttestationRef     string    `json:"attestation_ref"`
	Fingerprint        string    `json:"fingerprint"`
}

// Subject returns the envelope's six subject digests.
func (e EvidenceEnvelopeV1) Subject() Subject {
	return Subject{SubjectDigest: e.SubjectDigest, ConfigDigest: e.ConfigDigest, ModelDigest: e.ModelDigest,
		PromptDigest: e.PromptDigest, ToolDigest: e.ToolDigest, PolicyDigest: e.PolicyDigest}
}

// Validate checks every field's shape. It does not check that Fingerprint equals the subject's
// fingerprint or that AttestationRef names this qualification: those are verification outcomes
// (Client.Check), so a self-inconsistent statement is a fingerprint mismatch, not a parse error.
func (e EvidenceEnvelopeV1) Validate() error {
	bad := func(field string) error { return fmt.Errorf("%s: %w", field, ErrInvalidStatement) }
	if err := e.Subject().Validate(); err != nil {
		return err
	}
	if err := ValidateScope(e.Purpose, e.Environment); err != nil {
		return err
	}
	switch {
	case e.CoverageMode != CoverageFull && e.CoverageMode != CoveragePartial:
		return bad("coverage_mode")
	case !uuidV7Pattern.MatchString(e.BenchmarkVersionID):
		return bad("benchmark_version_id")
	case !uuidV7Pattern.MatchString(e.DatasetVersionID):
		return bad("dataset_version_id")
	case !uuidV7Pattern.MatchString(e.RubricVersionID):
		return bad("rubric_version_id")
	case len(e.GraderVersions) < 1 || len(e.GraderVersions) > MaxGraders:
		return bad("grader_versions")
	case ValidateIssuer(e.Issuer) != nil:
		return bad("issuer")
	case !refPattern.MatchString(e.AttestationRef):
		return bad("attestation_ref")
	case !digestPattern.MatchString(e.Fingerprint):
		return bad("fingerprint")
	}
	seen := map[string]bool{}
	for _, g := range e.GraderVersions {
		if !graderPattern.MatchString(g) || seen[g] {
			return bad("grader_versions")
		}
		seen[g] = true
	}
	for _, at := range []time.Time{e.IssuedAt, e.ExpiresAt} {
		if at.IsZero() || at.Nanosecond()%1000 != 0 || at.UTC().Year() < 2000 || at.UTC().Year() > 9999 {
			return bad("timestamp")
		}
	}
	if !e.ExpiresAt.After(e.IssuedAt) {
		return bad("expires_at")
	}
	return nil
}

// ValidateScope checks a purpose (^[a-z][a-z0-9_.-]{0,63}$, the AGP run-start vocabulary) and a
// canonical environment with the envelope's own rules.
func ValidateScope(purpose, environment string) error {
	if !purposePattern.MatchString(purpose) {
		return fmt.Errorf("purpose: %w", ErrInvalidStatement)
	}
	if !slices.Contains(Environments, environment) {
		return fmt.Errorf("environment: %w", ErrInvalidStatement)
	}
	return nil
}

// ValidateIssuer checks an issuer URN with the envelope's rule (deployments check their
// configured issuer at boot instead of failing every write).
func ValidateIssuer(issuer string) error {
	if !issuerPattern.MatchString(issuer) {
		return fmt.Errorf("issuer: %w", ErrInvalidStatement)
	}
	return nil
}

// StatementV1 is QualificationAttestationStatementV1, the signed payload: the envelope bound
// to one qualification row of one tenant, its agent version and its state.
type StatementV1 struct {
	Schema          string             `json:"schema"`
	QualificationID string             `json:"qualification_id"`
	TenantID        string             `json:"tenant_id"`
	AgentVersionID  string             `json:"agent_version_id"`
	State           string             `json:"state"`
	Envelope        EvidenceEnvelopeV1 `json:"envelope"`
}

// Validate checks the statement and its envelope.
func (s StatementV1) Validate() error {
	bad := func(field string) error { return fmt.Errorf("%s: %w", field, ErrInvalidStatement) }
	switch {
	case s.Schema != StatementSchema:
		return bad("schema")
	case !uuidV7Pattern.MatchString(s.QualificationID):
		return bad("qualification_id")
	case !uuidV7Pattern.MatchString(s.TenantID):
		return bad("tenant_id")
	case !uuidV7Pattern.MatchString(s.AgentVersionID):
		return bad("agent_version_id")
	case s.State != StateQualified && s.State != StateBlocked:
		return bad("state")
	}
	return s.Envelope.Validate()
}

// AttestationRef is the reference DEP's qualified/blocked events carry for a qualification's
// attestation: a domain-separated digest of the tenant and qualification ids. It holds no UUID
// (P0 redaction rewrites UUIDs in event data), is unique per qualification, and a consumer
// recomputes it from the event subject and its own tenant.
func AttestationRef(tenantID, qualificationID string) string {
	sum := sha256.Sum256([]byte("ent-harness/qualification-attestation-ref/v1\n" + tenantID + "\n" + qualificationID))
	return AttestationRefPrefix + hex.EncodeToString(sum[:])
}

// AttestationResponseV1 is the public body of GET /v1/qualifications/{id}/attestation: the
// signed canonical statement, its signature and key, and the row's current and revocation
// status. DEP writes it; Client reads it.
type AttestationResponseV1 struct {
	QualificationID string          `json:"qualification_id"`
	Statement       json.RawMessage `json:"statement"`
	Algorithm       string          `json:"algorithm"`
	KeyID           string          `json:"key_id"`
	Signature       string          `json:"signature"`
	Current         bool            `json:"current"`
	Revoked         bool            `json:"revoked"`
	RevokedAt       *time.Time      `json:"revoked_at"`
}

// ---- keyring

// KeyringKey is one keyring entry. Field order is the canonical key order.
type KeyringKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Status    string `json:"status"`
}

// Keyring is the verification keyring (the Helm rotation values render it). Field order is the
// canonical key order.
type Keyring struct {
	Keys   []KeyringKey `json:"keys"`
	Schema string       `json:"schema"`
}

// KeyID names a public key: "ed25519:" + hex of the first 16 bytes of its SHA-256 (the scheme
// of the gold-export and intake-manifest keyrings).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:16])
}

// ParseSeed accepts exactly 32 raw bytes or exactly 64 lowercase hex digits.
func ParseSeed(raw []byte) (ed25519.PrivateKey, error) {
	seed := raw
	if len(raw) == 2*ed25519.SeedSize {
		decoded, err := hex.DecodeString(string(raw))
		if err != nil || hex.EncodeToString(decoded) != string(raw) {
			return nil, fmt.Errorf("seed encoding: %w", ErrSigningKey)
		}
		seed = decoded
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed length: %w", ErrSigningKey)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParseKeyring parses the keyring strictly: exactly the bytes encoding/json produces for the
// parsed value (optionally followed by one newline), so any other spacing, key order, case,
// escaping, duplicate key or trailing data is rejected; no unknown field; the known schema; 1..16
// keys sorted ascending by unique key_id; each key_id equal to KeyID(public_key); each public key
// 64 lowercase hex digits; each status in the closed set; exactly one active key.
func ParseKeyring(raw []byte) (Keyring, error) {
	body := bytes.TrimSuffix(raw, []byte("\n"))
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var ring Keyring
	if err := dec.Decode(&ring); err != nil {
		return Keyring{}, fmt.Errorf("decode: %w", ErrKeyring)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Keyring{}, fmt.Errorf("trailing data: %w", ErrKeyring)
	}
	canonical, err := json.Marshal(ring)
	if err != nil || !bytes.Equal(canonical, body) {
		return Keyring{}, fmt.Errorf("not canonical: %w", ErrKeyring)
	}
	if ring.Schema != KeyringSchema || len(ring.Keys) < 1 || len(ring.Keys) > MaxKeyringKeys {
		return Keyring{}, fmt.Errorf("schema or size: %w", ErrKeyring)
	}
	active := 0
	for i, k := range ring.Keys {
		if !keyIDPattern.MatchString(k.KeyID) || !pubKeyPattern.MatchString(k.PublicKey) || (i > 0 && ring.Keys[i-1].KeyID >= k.KeyID) {
			return Keyring{}, fmt.Errorf("key shape or order: %w", ErrKeyring)
		}
		pub, _ := hex.DecodeString(k.PublicKey)
		if KeyID(pub) != k.KeyID {
			return Keyring{}, fmt.Errorf("key id does not name its public key: %w", ErrKeyring)
		}
		switch k.Status {
		case KeyActive:
			active++
		case KeyRetired, KeyRevoked:
		default:
			return Keyring{}, fmt.Errorf("key status: %w", ErrKeyring)
		}
	}
	if active != 1 {
		return Keyring{}, fmt.Errorf("exactly one active key required: %w", ErrKeyring)
	}
	return ring, nil
}

// lookup returns the entry for keyID.
func (k Keyring) lookup(keyID string) (KeyringKey, ed25519.PublicKey, bool) {
	for _, entry := range k.Keys {
		if entry.KeyID == keyID {
			pub, err := hex.DecodeString(entry.PublicKey)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				return KeyringKey{}, nil, false
			}
			return entry, ed25519.PublicKey(pub), true
		}
	}
	return KeyringKey{}, nil, false
}

// SigningKey returns priv only when its public key is the keyring's single active key.
func (k Keyring) SigningKey(priv ed25519.PrivateKey) (ed25519.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrSigningKey
	}
	pub := priv.Public().(ed25519.PublicKey)
	entry, known, ok := k.lookup(KeyID(pub))
	if !ok || entry.Status != KeyActive || !bytes.Equal(known, pub) {
		return nil, fmt.Errorf("seed is not the active keyring key: %w", ErrSigningKey)
	}
	return priv, nil
}
