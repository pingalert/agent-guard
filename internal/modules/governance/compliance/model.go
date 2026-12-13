// Package compliance serves the compliance report export: one tenant-scoped, read-only
// report over a time window: decision counts by outcome, approvals granted and refused, kill
// events, attestation failures, the audit-chain verification result and the assurance
// evidence index. GET /v1/compliance/report?from=&to=&format=json|csv.
//
// Canonical JSON and the manifest: manifest_sha256 is the SHA-256 (hex) of encoding/json's
// output for Body, the report without manifest_sha256 and signature (struct field order, map
// keys sorted, no generated-at timestamp), so the same data in the same window always yields
// the same digest. Signature is {key_id, algorithm, value} over those same bytes (SignatureDomain), null without a verdict key.
package compliance

import (
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

// Pack gates the route: the report reads the policy decision log, so it follows that pack.
const Pack kernel.PackID = "agp.policy"

// ReportRoute is the route served by NewHandler.
const ReportRoute = "GET /v1/compliance/report"

// VerifyRoute checks a report the server returned earlier: the caller posts the report JSON.
const VerifyRoute = "POST /v1/compliance/report/verify"

// MaxVerifyBody bounds the posted report.
const MaxVerifyBody = 4 << 20

// Version names the report layout; fields are added, never renamed or removed.
const Version = "compliance-report/v1"

const (
	// DefaultRange is the window when neither bound is given; MaxRange is the widest accepted.
	DefaultRange = 30 * 24 * time.Hour
	MaxRange     = 92 * 24 * time.Hour
	// MaxChainEvents bounds the audit rows re-hashed for one report.
	MaxChainEvents = 200000
)

// Errors, mapped to ErrorV1 by the handler.
var (
	ErrUnauthenticated = errors.New("compliance: unauthenticated")
	ErrForbidden       = errors.New("compliance: forbidden")
	ErrNotFound        = errors.New("compliance: not found")
	ErrInvalid         = errors.New("compliance: invalid argument")
	ErrRangeTooLarge   = errors.New("compliance: range too large")
	ErrUnavailable     = errors.New("compliance: unavailable")
)

// Window is the half-open interval [From, To) the report covers.
type Window struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Decisions counts the policy decision log by outcome; every outcome key is always present.
type Decisions struct {
	Total     int64            `json:"total"`
	ByOutcome map[string]int64 `json:"by_outcome"`
}

// Approvals counts human approvals decided in the window.
type Approvals struct {
	Granted int64 `json:"granted"`
	Refused int64 `json:"refused"`
	Expired int64 `json:"expired"`
}

// KillEvents counts kill records created in the window.
type KillEvents struct {
	Total   int64            `json:"total"`
	ByScope map[string]int64 `json:"by_scope"`
}

// AuditChain is the verification of the tenant's audit hash chain over the window: each row's
// hash is recomputed (audit.HashEvent) and linked to its predecessor.
type AuditChain struct {
	OK     bool  `json:"ok"`
	Events int64 `json:"events"`
	// Truncated: the window held more rows than Cap, so only the first Cap were checked. OK
	// still means "no broken link among the rows checked"; it is not a tamper finding.
	Truncated   bool   `json:"truncated"`
	RowsChecked int64  `json:"rows_checked"`
	Cap         int64  `json:"cap"`
	Head        string `json:"head_hash,omitempty"`
	BrokenA     int64  `json:"broken_at_sequence,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// Body is the digested part of the report.
type Body struct {
	Version             string        `json:"version"`
	TenantID            string        `json:"tenant_id"`
	Window              Window        `json:"window"`
	Decisions           Decisions     `json:"decisions"`
	Approvals           Approvals     `json:"approvals"`
	KillEvents          KillEvents    `json:"kill_events"`
	AttestationFailures int64         `json:"attestation_failures"`
	AuditChain          AuditChain    `json:"audit_chain"`
	EvidenceIndex       EvidenceIndex `json:"evidence_index"`
}

// Signature is the verdict key's Ed25519 signature (standard base64) over SignatureDomain, a
// NUL byte and the canonical JSON of Body.
type Signature struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Report is Body plus its manifest digest and (when a verdict key exists) signature.
type Report struct {
	Body
	ManifestSHA256 string     `json:"manifest_sha256"`
	Signature      *Signature `json:"signature"`
}

// Verification is the answer of VerifyRoute. The posted report's body is put into canonical form again and
// compared with manifest_sha256 (reason "manifest_mismatch" when it differs), then the signature is checked
// over those canonical bytes against the verdict public keyring: Valid is true for reason "verified" (an
// active key) or "retired_key"; otherwise "unsigned" (the report has no signature), "unknown_key",
// "key_expired" or "invalid_signature". Nothing is rebuilt or signed. KeyID is the posted signature's.
type Verification struct {
	Valid  bool   `json:"valid"`
	KeyID  string `json:"key_id"`
	Reason string `json:"reason"`
}

// Reasons of a Verification besides the keyring's own.
const (
	ReasonUnsigned         = "unsigned"
	ReasonManifestMismatch = "manifest_mismatch"
	ReasonTenantMismatch   = "tenant_mismatch"
)
