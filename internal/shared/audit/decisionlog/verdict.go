package decisionlog

// Signed verdicts. Each
// decision row the Tool Gateway writes is signed, in the transaction that inserts it, with a
// dedicated Ed25519 verdict key: never the qualification attestation key, never the
// policy signing key. The signature is over the verdict domain, one NUL byte and the canonical
// JSON (policyversion.CanonicalJSON: sorted keys, no white space) of Verdict:
//
//	"ent-harness/verdict/v1" 0x00 {"alternative":...}
//
//	{"alternative":null,"decided_at":"<UTC, microseconds>","decision_id":"<uuid>",
//	 "input_sha256":"sha256:<hex>"|null,"outcome":"<allowed|denied|failed|flagged>",
//	 "policy_outcome":"<allow|deny|require_approval|steer>"|null,
//	 "policy_version_digest":"<the row's policy label>","tenant_id":"<uuid>"}
//
// input_sha256 is the digest of the canonical policy input the row stores (null when it stores
// none); policy_outcome is what the policy answered for that input (the recorded side of a
// replay; null when the row stores none); policy_version_digest is the row's policy label (policy_bundle: the tenant version as
// <template_id>-v<n>@sha256:<content digest>, or the platform bundle as <version>@sha256:<digest>);
// alternative is the approved alternative of a steer as the row stores it, and null on every
// row that is not steered:
//
//	{"tool":"<the row's alternative_tool>"}                          the form before
//	{"args_sha256":"sha256:<hex>","reason":"<text>","tool":"<tool>"}  members present only when the row has them
//
// args_sha256 is the digest of the row's alternative_args, the canonical JSON object of the
// steer's replacement arguments (CanonicalArgs), and reason is the policy's reason text
// (alternative_reason). The signed set is versioned by presence, not by a new domain: a member
// the row does not store is absent from the signed object, so every row signed before
// (which stored neither) and every steer that named neither signs and verifies byte for byte as
// it did, while a row that stores either can only verify with it (changing or removing it
// invalidates the signature).
//
// Verdict v2. The stage column (the gate that decided the row) was outside the signed
// set, so an allow released by an approval or a capped pre-approval, rewritten to stage policy,
// signed the same (allow, allowed) pair as a genuine policy allow and replayed as same. Every row
// is now signed as v2: the same object with one more member, "stage":"<the row's stage>", under
// the domain "ent-harness/verdict/v2":
//
//	"ent-harness/verdict/v2" 0x00 {"alternative":...,"stage":"policy","tenant_id":...}
//
// A v1 signature (no stage member, domain v1) still verifies for a row signed before v2, as a
// row whose stage is not signed (VerdictKeyring.VerifyRow reports the version). The verifiers
// accept v1 only inside a compatibility window: VerdictKeyring.SetV1NotAfter closes it, after
// which a v1-signed row decided later verifies as verdict_v1_retired (not valid). A v2 signature
// never verifies as v1 or the other way round: the domains differ.
//
// Anything else the verdict key signs (compliance reports) goes through SignBytes under a
// domain of its own, so no signature of one kind verifies as the other.
//
// The row keeps the signature (standard base64 of the 64-byte Ed25519 signature) and the key id
// ("ed25519:" + hex of the first 16 bytes of SHA-256 of the public key, the scheme of the
// attestation keyrings). A row written without a key is unsigned: both columns are NULL.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
)

// VerdictDomain separates a verdict's signed bytes from anything else the verdict key signs:
// the domain of a v1 verdict (no stage member).
const VerdictDomain = "ent-harness/verdict/v1"

// VerdictDomainV2 is the domain of a v2 verdict, which signs the row's stage.
const VerdictDomainV2 = "ent-harness/verdict/v2"

// domainPrefix is what every domain SignBytes accepts starts with.
const domainPrefix = "ent-harness/"

// ErrDomain: a SignBytes domain is a verdict domain, holds a NUL byte or does not start with
// domainPrefix.
var ErrDomain = errors.New("decisionlog: a signing domain must start with ent-harness/, hold no NUL byte and not be a verdict domain")

// VerdictTimeLayout is the one form decided_at is signed in (the audit hash's form).
const VerdictTimeLayout = "2006-01-02T15:04:05.000000Z"

// MaxInputBytes bounds the canonical policy input a decision row stores. A larger input is not
// stored (the decision then replays as input_unavailable); the Tool Gateway never decides on one
// (it denies input_too_large first). 128 KiB: a full history (policy.MaxHistory bounded entries
// of at most about 815 bytes each, policy.BoundHistoryEntry) and at least 16 KiB for the rest
// of the input. Governance 0025 sizes the table's check (input_json::text) to twice this.
const MaxInputBytes = 128 << 10

// Policy outcomes of the first gate, as the policy returned them (policy_outcome).
var policyOutcomes = map[string]bool{"allow": true, "deny": true, "require_approval": true, "steer": true}

// ErrVerdictKey: a verdict key file is not an Ed25519 seed.
var ErrVerdictKey = errors.New("decisionlog: the verdict signing key must be an Ed25519 seed: 64 lowercase hex digits or 32 raw bytes")

// Verdict is what a decision row's signature covers.
type Verdict struct {
	DecisionID          string          `json:"decision_id"`
	TenantID            string          `json:"tenant_id"`
	DecidedAt           string          `json:"decided_at"`
	InputSHA256         *string         `json:"input_sha256"`
	PolicyVersionDigest string          `json:"policy_version_digest"`
	Outcome             string          `json:"outcome"`
	PolicyOutcome       *string         `json:"policy_outcome"`
	Alternative         json.RawMessage `json:"alternative"`
	// Stage is the row's stage, signed from v2 on; nil is a v1 verdict, whose message
	// has no stage member.
	Stage *string `json:"stage,omitempty"`
}

// WithStage is v as a v2 verdict over the row's stage.
func (v Verdict) WithStage(stage string) Verdict {
	v.Stage = &stage
	return v
}

// WithoutStage is v as a v1 verdict (no stage member).
func (v Verdict) WithoutStage() Verdict {
	v.Stage = nil
	return v
}

// Version is 2 for a verdict that signs the stage, 1 otherwise.
func (v Verdict) Version() int {
	if v.Stage != nil {
		return 2
	}
	return 1
}

// domain is the verdict's signing domain.
func (v Verdict) domain() string {
	if v.Stage != nil {
		return VerdictDomainV2
	}
	return VerdictDomain
}

// Alternative is a steer's approved alternative as a decision row stores it: the tool, the
// canonical replacement arguments (CanonicalArgs; nil when the policy named none) and the
// policy's reason text ("" when it gave none).
type Alternative struct {
	Tool   string
	Args   []byte
	Reason string
}

// MaxAlternativeArgsBytes bounds the canonical replacement arguments of a steer
// (policy.MaxSteerArgsBytes).
const MaxAlternativeArgsBytes = 16 << 10

// MaxAlternativeReasonRunes bounds a steer's reason text (policy.MaxSteerReasonRunes).
const MaxAlternativeReasonRunes = 256

// CanonicalArgs returns the canonical form of a steer's replacement arguments: one JSON object,
// members sorted by name, no white space, strings without HTML escaping, numbers as written;
// ok false when raw is not one object or exceeds MaxAlternativeArgsBytes. It is idempotent, so a
// stored value canonicalises to itself.
func CanonicalArgs(raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > MaxAlternativeArgsBytes || trimmed[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var object map[string]any
	if err := dec.Decode(&object); err != nil || object == nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(object); err != nil {
		return nil, false
	}
	canonical := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	if len(canonical) > MaxAlternativeArgsBytes {
		return nil, false
	}
	return canonical, true
}

// signed is the object the verdict signs for an alternative (see the header).
func (a Alternative) signed() json.RawMessage {
	if a.Tool == "" {
		return nil
	}
	members := map[string]string{"tool": a.Tool}
	if len(a.Args) > 0 {
		members["args_sha256"] = InputDigest(a.Args)
	}
	if a.Reason != "" {
		members["reason"] = a.Reason
	}
	raw, _ := json.Marshal(members)
	return raw
}

// NewVerdict builds the signed fields of one row. input is the canonical policy input the row
// stores, nil when it stores none; policyOutcome is the row's policy_outcome and alternativeTool
// its alternative_tool, each "" when it stores none.
func NewVerdict(decisionID, tenantID string, decidedAt time.Time, input []byte, policyLabel, outcome, policyOutcome, alternativeTool string) Verdict {
	return NewVerdictWithAlternative(decisionID, tenantID, decidedAt, input, policyLabel, outcome, policyOutcome, Alternative{Tool: alternativeTool})
}

// NewVerdictWithAlternative is NewVerdict for a row that also stores a steer's arguments and
// reason. An Alternative with only a tool is NewVerdict's.
func NewVerdictWithAlternative(decisionID, tenantID string, decidedAt time.Time, input []byte, policyLabel, outcome, policyOutcome string, alternative Alternative) Verdict {
	v := Verdict{DecisionID: decisionID, TenantID: tenantID, DecidedAt: decidedAt.UTC().Truncate(time.Microsecond).Format(VerdictTimeLayout),
		PolicyVersionDigest: policyLabel, Outcome: outcome}
	if policyOutcome != "" {
		v.PolicyOutcome = &policyOutcome
	}
	v.Alternative = alternative.signed()
	if len(input) > 0 {
		digest := InputDigest(input)
		v.InputSHA256 = &digest
	}
	return v
}

// InputDigest is "sha256:" + hex of SHA-256 of the canonical input.
func InputDigest(input []byte) string {
	sum := sha256.Sum256(input)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Message is the canonical JSON the signature covers.
func (v Verdict) Message() ([]byte, error) {
	if len(v.Alternative) == 0 {
		v.Alternative = json.RawMessage("null")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return policyversion.CanonicalJSON(raw)
}

// VerdictSigner signs decision rows with the verdict key.
type VerdictSigner struct {
	key   ed25519.PrivateKey
	keyID string
	// notAfter is the key's not_after in the verdict public keyring (RequireActive sets it);
	// after it Sign and SignBytes refuse (ErrVerdictKeyExpired). Zero: unbounded.
	notAfter time.Time
	// tenant is the key's tenant scope (RequireScope sets it): a data plane's key signs
	// only that tenant's verdicts and nothing with SignBytes. "": platform-wide.
	tenant string
}

// ErrVerdictKeyTenant: a per-plane key was asked to sign another tenant's verdict, or to sign
// with SignBytes.
var ErrVerdictKeyTenant = errors.New("decisionlog: a data plane's verdict key signs only its own tenant's decision rows")

// TenantScope is the tenant the signer's key is scoped to, "" for a platform-wide key.
func (s *VerdictSigner) TenantScope() string { return s.tenant }

// ErrVerdictKeyExpired: the signing key's not_after has passed; nothing is signed.
var ErrVerdictKeyExpired = errors.New("decisionlog: the verdict signing key is past its not_after in the verdict public keyring")

func (s *VerdictSigner) expired() bool { return !s.notAfter.IsZero() && time.Now().After(s.notAfter) }

// ParseVerdictSeed reads a verdict key file: exactly 64 lowercase hex digits or 32 raw bytes,
// the first form optionally followed by one newline. No error carries the file's bytes.
func ParseVerdictSeed(raw []byte) (*VerdictSigner, error) {
	seed := raw
	if trimmed := bytes.TrimSuffix(raw, []byte("\n")); len(trimmed) == 2*ed25519.SeedSize {
		decoded, err := hex.DecodeString(string(trimmed))
		if err != nil || hex.EncodeToString(decoded) != string(trimmed) {
			return nil, ErrVerdictKey
		}
		seed = decoded
	}
	if len(seed) != ed25519.SeedSize {
		return nil, ErrVerdictKey
	}
	key := ed25519.NewKeyFromSeed(seed)
	return &VerdictSigner{key: key, keyID: VerdictKeyID(key.Public().(ed25519.PublicKey))}, nil
}

// VerdictKeyID names a public key: "ed25519:" + hex of the first 16 bytes of its SHA-256.
func VerdictKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:16])
}

// NotAfter is the not_after of the signer's key in the verdict public keyring (RequireActive
// binds it); the zero time when the key is unbounded.
func (s *VerdictSigner) NotAfter() time.Time { return s.notAfter }

// KeyID is the signer's key id.
func (s *VerdictSigner) KeyID() string { return s.keyID }

// PublicKey is the signer's public key.
func (s *VerdictSigner) PublicKey() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// SignedBytes is what a verdict's signature covers: its domain (VerdictDomain for v1,
// VerdictDomainV2 for v2), one NUL byte, Message().
func (v Verdict) SignedBytes() ([]byte, error) {
	msg, err := v.Message()
	if err != nil {
		return nil, err
	}
	return domainBytes(v.domain(), msg), nil
}

func domainBytes(domain string, payload []byte) []byte {
	out := make([]byte, 0, len(domain)+1+len(payload))
	return append(append(append(out, domain...), 0), payload...)
}

// validDomain: a domain of its own (not a verdict's), under the fixed prefix, without a NUL
// byte (so the first NUL of the signed bytes always ends the domain).
func validDomain(domain string) bool {
	return domain != VerdictDomain && domain != VerdictDomainV2 && strings.HasPrefix(domain, domainPrefix) && len(domain) > len(domainPrefix) &&
		!strings.ContainsRune(domain, 0)
}

// Sign returns the standard base64 signature over v's SignedBytes.
func (s *VerdictSigner) Sign(v Verdict) (string, error) {
	if s == nil {
		return "", ErrUnavailable
	}
	if s.expired() {
		return "", ErrVerdictKeyExpired
	}
	if s.tenant != "" && v.TenantID != s.tenant {
		return "", ErrVerdictKeyTenant
	}
	msg, err := v.SignedBytes()
	if err != nil {
		return "", ErrInvalid
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, msg)), nil
}

// SignBytes returns the standard base64 signature over domain, one NUL byte and payload, for
// whatever else the verdict key signs. The verdict domain, a domain outside domainPrefix
// and one holding a NUL byte are ErrDomain.
func (s *VerdictSigner) SignBytes(domain string, payload []byte) (string, error) {
	if s == nil {
		return "", ErrUnavailable
	}
	if s.expired() {
		return "", ErrVerdictKeyExpired
	}
	if s.tenant != "" {
		return "", ErrVerdictKeyTenant
	}
	if !validDomain(domain) {
		return "", ErrDomain
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, domainBytes(domain, payload))), nil
}

// VerifyVerdict reports whether signature is pub's valid signature over v's SignedBytes.
func VerifyVerdict(pub ed25519.PublicKey, v Verdict, signature string) bool {
	msg, err := v.SignedBytes()
	return err == nil && verifyDomain(pub, msg, signature)
}

// VerifyBytes reports whether signature is pub's valid SignBytes signature over domain and
// payload; false for any domain SignBytes refuses.
func VerifyBytes(pub ed25519.PublicKey, domain string, payload []byte, signature string) bool {
	return validDomain(domain) && verifyDomain(pub, domainBytes(domain, payload), signature)
}

func verifyDomain(pub ed25519.PublicKey, msg []byte, signature string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// CanonicalInput returns the canonical JSON of a policy input document, bounded by
// MaxInputBytes; ok false when it is not one JSON object or is too large. raw may be the jsonb
// text the table returns (white space after ':' and ','), up to twice MaxInputBytes (the bound
// of governance 0025's check), so a stored input always canonicalises again.
func CanonicalInput(raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	canonical, err := policyversion.CanonicalJSONWithin(trimmed, 2*MaxInputBytes, MaxInputBytes)
	if err != nil || len(canonical) > MaxInputBytes {
		return nil, false
	}
	return canonical, true
}
