// Package govsnapshot is the signed per-tenant governance snapshot format of a hybrid
// deployment: the snapshot and its head, their canonical encoding and digests, the
// signer, the keyring verifier, and the rules a data plane applies to what it is served (state.go). Control's
// builder and publisher and tool-gw's fetcher and holder import it. It is standard library only, reads no clock
// (every rule takes now) and does no I/O.
//
// Both documents are canonical JSON in the bundle manifest's sense (internal/shared/bundle/model.go): compact, the
// member order of the types below, every kind sorted by its key, document times whole-second UTC, row times UTC with
// exactly six fractional digits (RowTimeLayout), JSON-schema members with their own members sorted. A served document
// is refused unless re-encoding it gives the same bytes, so unknown, missing, duplicate or case-variant members, white
// space and trailing data are refused. The schema string is the first member of each signed body, so it is signed and
// covered by digest; a document of a schema this package does not know is refused (ErrSchema).
//
// digest is "sha256:" and the hex SHA-256 of the canonical body: every member before digest. The signature is ECDSA
// P-256 over SHA-256 of a domain, one NUL byte and the canonical body (the verdict's domain separation,
// internal/shared/audit/decisionlog/verdict.go), standard base64 of ASN.1 DER (the kill snapshot's convention,
// internal/shared/kill/snapshot.go). key_id and signature are outside the digest, so signing a snapshot again under a
// new key keeps its sequence and digest (rotation).
//
// ContentDigest is the digest of a snapshot's content: its canonical body without sequence and built_at. The
// publisher raises sequence exactly when the content digest changes; digest, which covers both, is what a head names.
package govsnapshot

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Schemas, signing domains and the row time form.
const (
	SnapshotSchema = "ent-harness.governance.snapshot.v1"
	HeadSchema     = "ent-harness.governance.head.v1"
	SnapshotDomain = "ent-harness/governance-snapshot/v1"
	HeadDomain     = "ent-harness/governance-head/v1"
	// RowTimeLayout is the one form of a row's time: Postgres keeps microseconds, and a policy version's signature
	// covers published_at at microseconds (internal/shared/contracts/policyversion/version.go).
	RowTimeLayout = "2006-01-02T15:04:05.000000Z"
)

// Bounds of a served head and snapshot: sizes, row counts, keys and timing.
const (
	MaxHeadBytes     = 4 << 10
	MaxSnapshotBytes = 16 << 20
	MaxToolVersions  = 4096  // and, which have at most one row per live tool version
	MaxAgents        = 10000 // S3, and, which has at most one row per live agent
	MaxDelegations   = 20000 //
	MaxKeys          = 4
	MaxTTL           = 30 * time.Second // kill.MaxTTL: a head's ttl_seconds and a plane's TTL
	MaxSkew          = 30 * time.Second // kill.MaxSkew
)

// Refusals. Each names one check, so a plane can count failures by reason; any of them leaves what it holds unchanged.
var (
	ErrConfig      = errors.New("govsnapshot: a signer needs a plain key id and a P-256 key; a verifier a UUIDv7 tenant, 1 to 4 such keys, 0 < TTL <= 30s and 0 <= skew <= 30s")
	ErrSize        = errors.New("govsnapshot: document over a size bound")
	ErrSchema      = errors.New("govsnapshot: unknown schema")
	ErrMalformed   = errors.New("govsnapshot: malformed or non-canonical document")
	ErrUnknownKey  = errors.New("govsnapshot: key_id is not in the keyring")
	ErrDigest      = errors.New("govsnapshot: digest does not match the body")
	ErrSignature   = errors.New("govsnapshot: signature does not verify")
	ErrTenant      = errors.New("govsnapshot: document of another tenant")
	ErrStale       = errors.New("govsnapshot: head is stale")
	ErrFuture      = errors.New("govsnapshot: head is issued in the future")
	ErrRollback    = errors.New("govsnapshot: head is older than the last accepted head")
	ErrMismatch    = errors.New("govsnapshot: snapshot is not the one the head names")
	ErrUnavailable = errors.New("govsnapshot: no fresh head and snapshot pair")
)

var (
	uuidV7        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	keyIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Kinds are the seven kinds of a snapshot (to), each sorted by its key.
type Kinds struct {
	ToolVersions    []ToolVersion     `json:"tool_versions"`
	Delegations     []Delegation      `json:"delegations"`
	Agents          []Agent           `json:"agents"`
	TrustScores     []TrustScore      `json:"trust_scores"`
	BlastRadius     []BlastRadius     `json:"blast_radius"`
	HighConsequence []HighConsequence `json:"high_consequence"`
	PolicyVersion   *PolicyVersion    `json:"policy_version"`
}

// ToolVersion is, keyed by name and ordinal: a version of a live tool as the capability read computes it (R1).
type ToolVersion struct {
	Name          string           `json:"name"`
	Ordinal       int              `json:"ordinal"`
	Description   string           `json:"description"`
	JSONSchema    json.RawMessage  `json:"json_schema"`
	BaseRisk      string           `json:"base_risk"`
	Reversibility string           `json:"reversibility"`
	Environments  []string         `json:"environments"`
	Pending       bool             `json:"pending"`
	Output        OutputAttributes `json:"output"`
	OutputSchema  json.RawMessage  `json:"output_schema"` // null when none was approved
	Upstream      Upstream         `json:"upstream"`      // empty strings when no upstream MCP definition is pinned
	Quarantined   bool             `json:"quarantined"`
}

// OutputAttributes are a tool version's output attributes, the worst case when none was approved.
type OutputAttributes struct {
	Approved                bool   `json:"approved"`
	Classification          string `json:"classification"`
	ReadsPrivateData        bool   `json:"reads_private_data"`
	IngestsUntrustedContent bool   `json:"ingests_untrusted_content"`
	ExternalEgress          bool   `json:"external_egress"`
}

// Upstream is the upstream MCP definition a tool version pins.
type Upstream struct {
	Server           string `json:"server"`
	Name             string `json:"name"`
	DefinitionSHA256 string `json:"definition_sha256"`
}

// Delegation is, keyed by id: a delegation whose expires_at is after the snapshot's built_at (R3).
type Delegation struct {
	ID           string   `json:"id"`
	Grantor      string   `json:"grantor"`
	Grantee      string   `json:"grantee"`
	Parent       string   `json:"parent"` // "" for a root delegation, as R3 reads it
	Capabilities []string `json:"capabilities"`
	Environments []string `json:"environments"`
	NotBefore    string   `json:"not_before"` // RowTimeLayout
	ExpiresAt    string   `json:"expires_at"` // RowTimeLayout
	ChainDepth   int      `json:"chain_depth"`
	Sponsor      string   `json:"sponsor"`
	State        string   `json:"state"`
	CreatedAt    string   `json:"created_at"` // RowTimeLayout
}

// Agent is S3, keyed by id: a live agent (R3's sponsor, R8).
type Agent struct {
	ID                string `json:"id"`
	Sponsor           string `json:"sponsor"`
	AttachmentMode    string `json:"attachment_mode"`
	ControlMode       string `json:"control_mode"`
	ObservationTraces string `json:"observation_traces"`
}

// TrustScore is, keyed by agent id: the approved trust of a live agent (R6).
type TrustScore struct {
	AgentID    string `json:"agent_id"`
	TrustScore int    `json:"trust_score"`
}

// BlastRadius is, keyed by tool name and version: the approved blast radius of a live tool version (R6).
type BlastRadius struct {
	ToolName    string `json:"tool_name"`
	ToolVersion int    `json:"tool_version"`
	BlastRadius int    `json:"blast_radius"`
}

// HighConsequence is, keyed by tool name and version: an approved flag (R7).
type HighConsequence struct {
	ToolName        string `json:"tool_name"`
	ToolVersion     int    `json:"tool_version"`
	HighConsequence bool   `json:"high_consequence"`
}

// PolicyVersion is: the tenant's current published policy version, the columns R5 reads with its own signature.
type PolicyVersion struct {
	TenantID       string `json:"tenant_id"`
	Version        int    `json:"version"`
	TemplateID     string `json:"template_id"`
	TemplateDigest string `json:"template_digest"`
	Overlay        string `json:"overlay"` // overlay::text as R5 reads it
	OverlayDigest  string `json:"overlay_digest"`
	ContentDigest  string `json:"content_digest"`
	SigningKeyID   string `json:"signing_key_id"`
	Signature      string `json:"signature"`
	PublishedAt    string `json:"published_at"` // RowTimeLayout
}

// Snapshot is ent-harness.governance.snapshot.v1.
type Snapshot struct {
	Schema   string    `json:"schema"`
	TenantID string    `json:"tenant_id"`
	Sequence int64     `json:"sequence"`
	BuiltAt  time.Time `json:"built_at"`
	Kinds
	Digest    string `json:"digest"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type snapshotBody struct {
	Schema   string    `json:"schema"`
	TenantID string    `json:"tenant_id"`
	Sequence int64     `json:"sequence"`
	BuiltAt  time.Time `json:"built_at"`
	Kinds
}

type contentBody struct {
	Schema   string `json:"schema"`
	TenantID string `json:"tenant_id"`
	Kinds
}

// Head is ent-harness.governance.head.v1: it names the snapshot in force and is re-signed every ttl_seconds/3.
type Head struct {
	Schema         string    `json:"schema"`
	TenantID       string    `json:"tenant_id"`
	Sequence       int64     `json:"sequence"`
	SnapshotDigest string    `json:"snapshot_digest"`
	IssuedAt       time.Time `json:"issued_at"`
	TTLSeconds     int       `json:"ttl_seconds"`
	Digest         string    `json:"digest"`
	KeyID          string    `json:"key_id"`
	Signature      string    `json:"signature"`
}

type headBody struct {
	Schema         string    `json:"schema"`
	TenantID       string    `json:"tenant_id"`
	Sequence       int64     `json:"sequence"`
	SnapshotDigest string    `json:"snapshot_digest"`
	IssuedAt       time.Time `json:"issued_at"`
	TTLSeconds     int       `json:"ttl_seconds"`
}

func (s Snapshot) body() snapshotBody {
	return snapshotBody{Schema: s.Schema, TenantID: s.TenantID, Sequence: s.Sequence, BuiltAt: s.BuiltAt, Kinds: s.Kinds}
}

func (h Head) body() headBody {
	return headBody{Schema: h.Schema, TenantID: h.TenantID, Sequence: h.Sequence, SnapshotDigest: h.SnapshotDigest,
		IssuedAt: h.IssuedAt, TTLSeconds: h.TTLSeconds}
}

func cmpToolVersion(a, b ToolVersion) int {
	return cmp.Or(strings.Compare(a.Name, b.Name), cmp.Compare(a.Ordinal, b.Ordinal))
}
func cmpDelegation(a, b Delegation) int { return strings.Compare(a.ID, b.ID) }
func cmpAgent(a, b Agent) int           { return strings.Compare(a.ID, b.ID) }
func cmpTrust(a, b TrustScore) int      { return strings.Compare(a.AgentID, b.AgentID) }
func cmpBlast(a, b BlastRadius) int {
	return cmp.Or(strings.Compare(a.ToolName, b.ToolName), cmp.Compare(a.ToolVersion, b.ToolVersion))
}
func cmpConsequence(a, b HighConsequence) int {
	return cmp.Or(strings.Compare(a.ToolName, b.ToolName), cmp.Compare(a.ToolVersion, b.ToolVersion))
}

// ascending: every row's key is above the one before it, so the kind is sorted and its keys are unique.
func ascending[T any](rows []T, compare func(a, b T) int) bool {
	for i := 1; i < len(rows); i++ {
		if compare(rows[i-1], rows[i]) >= 0 {
			return false
		}
	}
	return true
}

// sorted is a copy of rows in key order, never nil: an empty kind is written [], as kill.Signer writes its entries.
func sorted[T any](rows []T, compare func(a, b T) int) []T {
	rows = append([]T{}, rows...)
	slices.SortStableFunc(rows, compare)
	return rows
}

// list is a copy of values, never nil: an empty list is written [].
func list(values []string) []string { return append([]string{}, values...) }

// canonicalObject is raw as one canonical JSON object: members sorted by name at every level, no white space, numbers
// as written. ok is false unless raw is exactly one JSON object.
func canonicalObject(raw json.RawMessage) (json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var object map[string]any
	if err := dec.Decode(&object); err != nil || object == nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	out, err := json.Marshal(object)
	return out, err == nil
}

func canonicalOrNull(raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return true
	}
	c, ok := canonicalObject(raw)
	return ok && bytes.Equal(c, raw)
}

func wholeSecondUTC(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond() == 0
}

// rowTime: s is in RowTimeLayout, which a parse matches exactly (six fractional digits, the literal Z).
func rowTime(s string) bool {
	_, err := time.Parse(RowTimeLayout, s)
	return err == nil
}

// FormatRowTime is t in RowTimeLayout, truncated to microseconds.
func FormatRowTime(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(RowTimeLayout)
}

func (s Snapshot) validate() error {
	k := s.Kinds
	switch {
	case s.Schema != SnapshotSchema:
		return ErrSchema
	case !uuidV7.MatchString(s.TenantID) || s.Sequence < 1:
		return ErrMalformed
	case !wholeSecondUTC(s.BuiltAt):
		return ErrMalformed
	case max(len(k.ToolVersions), len(k.BlastRadius), len(k.HighConsequence)) > MaxToolVersions:
		return ErrSize
	case max(len(k.Agents), len(k.TrustScores)) > MaxAgents:
		return ErrSize
	case len(k.Delegations) > MaxDelegations:
		return ErrSize
	case k.PolicyVersion != nil && k.PolicyVersion.TenantID != s.TenantID:
		return ErrTenant
	case k.PolicyVersion != nil && !rowTime(k.PolicyVersion.PublishedAt):
		return ErrMalformed
	case k.ToolVersions == nil || k.Delegations == nil || k.Agents == nil || k.TrustScores == nil || k.BlastRadius == nil || k.HighConsequence == nil:
		return ErrMalformed
	case !ascending(k.ToolVersions, cmpToolVersion), !ascending(k.Delegations, cmpDelegation), !ascending(k.Agents, cmpAgent),
		!ascending(k.TrustScores, cmpTrust), !ascending(k.BlastRadius, cmpBlast), !ascending(k.HighConsequence, cmpConsequence):
		return ErrMalformed
	}
	for _, t := range k.ToolVersions {
		if t.Environments == nil {
			return ErrMalformed
		}
		if c, ok := canonicalObject(t.JSONSchema); !ok || !bytes.Equal(c, t.JSONSchema) {
			return ErrMalformed
		}
		if !canonicalOrNull(t.OutputSchema) {
			return ErrMalformed
		}
	}
	for _, d := range k.Delegations {
		if d.Capabilities == nil || d.Environments == nil {
			return ErrMalformed
		}
		if !rowTime(d.NotBefore) || !rowTime(d.ExpiresAt) || !rowTime(d.CreatedAt) {
			return ErrMalformed
		}
	}
	return nil
}

func (h Head) validate() error {
	switch {
	case h.Schema != HeadSchema:
		return ErrSchema
	case !uuidV7.MatchString(h.TenantID) || h.Sequence < 1:
		return ErrMalformed
	case !wholeSecondUTC(h.IssuedAt):
		return ErrMalformed
	case !digestPattern.MatchString(h.SnapshotDigest):
		return ErrMalformed
	case h.TTLSeconds < 1 || time.Duration(h.TTLSeconds)*time.Second > MaxTTL:
		return ErrMalformed
	}
	return nil
}

// normalize is what the signer does before it validates: the schema when none is set, built_at in UTC whole seconds,
// every kind sorted by its key, every list non-nil (an empty list is written [], never null), every JSON-schema member
// canonical. The caller's slices are not changed.
func normalize(s Snapshot) Snapshot {
	if s.Schema == "" {
		s.Schema = SnapshotSchema
	}
	s.BuiltAt = s.BuiltAt.UTC().Truncate(time.Second)
	k := s.Kinds
	k.ToolVersions = sorted(k.ToolVersions, cmpToolVersion)
	for i, t := range k.ToolVersions {
		k.ToolVersions[i].Environments = list(t.Environments)
		if c, ok := canonicalObject(t.JSONSchema); ok {
			k.ToolVersions[i].JSONSchema = c
		}
		if c, ok := canonicalObject(t.OutputSchema); ok {
			k.ToolVersions[i].OutputSchema = c
		} else if string(t.OutputSchema) == "null" {
			k.ToolVersions[i].OutputSchema = nil
		}
	}
	k.Delegations = sorted(k.Delegations, cmpDelegation)
	for i, d := range k.Delegations {
		k.Delegations[i].Capabilities, k.Delegations[i].Environments = list(d.Capabilities), list(d.Environments)
	}
	k.Agents = sorted(k.Agents, cmpAgent)
	k.TrustScores = sorted(k.TrustScores, cmpTrust)
	k.BlastRadius = sorted(k.BlastRadius, cmpBlast)
	k.HighConsequence = sorted(k.HighConsequence, cmpConsequence)
	s.Kinds = k
	return s
}

func digestOf(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// signedHash is SHA-256 of the domain, one NUL byte and the canonical body: what the signature covers.
func signedHash(domain string, body []byte) []byte {
	sum := sha256.Sum256(append(append([]byte(domain), 0), body...))
	return sum[:]
}

// ContentDigest is the digest of the snapshot's content: its schema, tenant and seven kinds, canonical as the signer
// writes them, without sequence and built_at. It decides when the publisher raises sequence.
func ContentDigest(s Snapshot) (string, error) {
	s = normalize(s)
	if err := s.validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(contentBody{Schema: s.Schema, TenantID: s.TenantID, Kinds: s.Kinds})
	if err != nil {
		return "", ErrMalformed
	}
	return digestOf(body), nil
}

// Signer signs both documents with the dedicated governance snapshot key (decision GS-1).
type Signer struct {
	keyID string
	key   *ecdsa.PrivateKey
}

// onCurve reports whether k carries a point of its curve: both coordinates set (a key built by hand can leave one nil,
// and the first use then panics) and a point crypto/ecdh accepts (an off-curve point is an error).
func onCurve(k *ecdsa.PublicKey) bool {
	if k.X == nil || k.Y == nil {
		return false
	}
	_, err := k.ECDH()
	return err == nil
}

// NewSigner accepts only a P-256 key with its private scalar and a point on the curve, and a plain key id.
func NewSigner(keyID string, key *ecdsa.PrivateKey) (*Signer, error) {
	if !keyIDPattern.MatchString(keyID) || key == nil || key.Curve != elliptic.P256() {
		return nil, ErrConfig
	}
	if key.D == nil || !onCurve(&key.PublicKey) {
		return nil, ErrConfig
	}
	return &Signer{keyID: keyID, key: key}, nil
}

// KeyID is the signer's key id.
func (s *Signer) KeyID() string { return s.keyID }

func (s *Signer) sign(domain string, body []byte) (string, error) {
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, signedHash(domain, body))
	if err != nil {
		return "", ErrConfig
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignSnapshot normalizes, validates and signs snap and returns it with its wire bytes. A snapshot over a bound is
// ErrSize: its tenant gets no new snapshot. The digest, key_id and signature snap carries are ignored, so signing a
// verified snapshot again under a new key keeps its sequence and digest (rotation).
func (s *Signer) SignSnapshot(snap Snapshot) (Snapshot, []byte, error) {
	if s == nil {
		return Snapshot{}, nil, ErrConfig
	}
	snap = normalize(snap)
	if err := snap.validate(); err != nil {
		return Snapshot{}, nil, err
	}
	body, err := json.Marshal(snap.body())
	if err != nil {
		return Snapshot{}, nil, ErrMalformed
	}
	if snap.Signature, err = s.sign(SnapshotDomain, body); err != nil {
		return Snapshot{}, nil, err
	}
	snap.Digest, snap.KeyID = digestOf(body), s.keyID
	wire, err := json.Marshal(snap)
	if err != nil {
		return Snapshot{}, nil, ErrMalformed
	}
	if len(wire) > MaxSnapshotBytes {
		return Snapshot{}, nil, ErrSize
	}
	return snap, wire, nil
}

// SignHead validates and signs h (schema when none is set, issued_at in UTC whole seconds) and returns it with its
// wire bytes. A valid head is a few hundred bytes, far below MaxHeadBytes.
func (s *Signer) SignHead(h Head) (Head, []byte, error) {
	if s == nil {
		return Head{}, nil, ErrConfig
	}
	if h.Schema == "" {
		h.Schema = HeadSchema
	}
	h.IssuedAt = h.IssuedAt.UTC().Truncate(time.Second)
	if err := h.validate(); err != nil {
		return Head{}, nil, err
	}
	body, err := json.Marshal(h.body())
	if err != nil {
		return Head{}, nil, ErrMalformed
	}
	if h.Signature, err = s.sign(HeadDomain, body); err != nil {
		return Head{}, nil, err
	}
	h.Digest, h.KeyID = digestOf(body), s.keyID
	wire, err := json.Marshal(h)
	if err != nil {
		return Head{}, nil, ErrMalformed
	}
	return h, wire, nil
}

// Window is a plane's freshness window: its TTL (at most MaxTTL) and the clock skew it tolerates (its kill skew).
type Window struct {
	TTL  time.Duration
	Skew time.Duration
}

func (w Window) valid() bool { return w.TTL > 0 && w.TTL <= MaxTTL && w.Skew >= 0 && w.Skew <= MaxSkew }

// Fresh applies the kill snapshot's rule (internal/shared/kill/store.go) to a head: usable at now while
// now - TTL - skew <= issued_at <= now + skew, with TTL the smaller of the window's and the head's ttl_seconds.
func (w Window) Fresh(h Head, now time.Time) error {
	ttl := time.Duration(h.TTLSeconds) * time.Second
	if w.TTL < ttl {
		ttl = w.TTL
	}
	switch {
	case h.IssuedAt.After(now.Add(w.Skew)):
		return ErrFuture
	case h.IssuedAt.Before(now.Add(-ttl - w.Skew)):
		return ErrStale
	}
	return nil
}

// Verifier verifies a plane's documents: one tenant (the plane's HYBRID_TENANT_ID), its keyring of 1 to 4 public keys
// by key id, and its window.
type Verifier struct {
	tenantID string
	keys     map[string]*ecdsa.PublicKey
	window   Window
}

// NewVerifier needs a UUIDv7 tenant, 1 to MaxKeys P-256 keys with plain key ids and a point on the curve, and a valid
// window.
func NewVerifier(tenantID string, keys map[string]*ecdsa.PublicKey, window Window) (*Verifier, error) {
	if !uuidV7.MatchString(tenantID) || len(keys) < 1 || len(keys) > MaxKeys || !window.valid() {
		return nil, ErrConfig
	}
	ring := make(map[string]*ecdsa.PublicKey, len(keys))
	for id, pub := range keys {
		if !keyIDPattern.MatchString(id) || pub == nil || pub.Curve != elliptic.P256() {
			return nil, ErrConfig
		}
		if !onCurve(pub) {
			return nil, ErrConfig
		}
		ring[id] = pub
	}
	return &Verifier{tenantID: tenantID, keys: ring, window: window}, nil
}

// Window is the verifier's freshness window.
func (v *Verifier) Window() Window { return v.window }

// decode bounds raw before it parses it. The decoding itself is lenient, so a document of another schema is refused as
// ErrSchema by validate; strictness is check's: re-encoding must give raw byte for byte.
func decode(raw []byte, limit int, out any) error {
	if len(raw) == 0 || len(raw) > limit {
		return ErrSize
	}
	if json.Unmarshal(raw, out) != nil {
		return ErrMalformed
	}
	return nil
}

// check runs, in the design's order, everything after the content: canonical bytes (so unknown, missing, duplicate or
// case-variant members, white space and trailing data are refused), the key, the digest, the signature over the domain
// and the body, then the tenant.
func (v *Verifier) check(raw []byte, doc any, domain string, body any, digest, keyID, signature, tenantID string) error {
	wire, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(wire, raw) {
		return ErrMalformed
	}
	key, ok := v.keys[keyID]
	if !ok {
		return ErrUnknownKey
	}
	canonical, err := json.Marshal(body)
	if err != nil {
		return ErrMalformed
	}
	if digest != digestOf(canonical) {
		return ErrDigest
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || !ecdsa.VerifyASN1(key, signedHash(domain, canonical), sig) {
		return ErrSignature
	}
	if tenantID != v.tenantID {
		return ErrTenant
	}
	return nil
}

// Snapshot verifies raw as a snapshot of the verifier's tenant.
func (v *Verifier) Snapshot(raw []byte) (Snapshot, error) {
	if v == nil {
		return Snapshot{}, ErrConfig
	}
	var snap Snapshot
	if err := decode(raw, MaxSnapshotBytes, &snap); err != nil {
		return Snapshot{}, err
	}
	if err := snap.validate(); err != nil {
		return Snapshot{}, err
	}
	if err := v.check(raw, snap, SnapshotDomain, snap.body(), snap.Digest, snap.KeyID, snap.Signature, snap.TenantID); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// Head verifies raw as a head of the verifier's tenant. Freshness is State.AcceptHead's, which takes now.
func (v *Verifier) Head(raw []byte) (Head, error) {
	if v == nil {
		return Head{}, ErrConfig
	}
	var h Head
	if err := decode(raw, MaxHeadBytes, &h); err != nil {
		return Head{}, err
	}
	if err := h.validate(); err != nil {
		return Head{}, err
	}
	if err := v.check(raw, h, HeadDomain, h.body(), h.Digest, h.KeyID, h.Signature, h.TenantID); err != nil {
		return Head{}, err
	}
	return h, nil
}
