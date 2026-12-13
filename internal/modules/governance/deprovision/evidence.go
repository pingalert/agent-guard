package deprovision

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
)

const (
	// EvidenceDomain separates the evidence signature from anything else an Ed25519 key of the
	// verdict format signs: the signature covers EvidenceDomain, one NUL byte and the canonical
	// document (decisionlog.VerdictSigner.SignBytes).
	EvidenceDomain = "ent-harness/deprovision-evidence/v1"
	// evidenceVersion is the document's version field.
	evidenceVersion = "1"
	// evidenceTimeLayout is RFC 3339 in UTC with microseconds.
	evidenceTimeLayout = "2006-01-02T15:04:05.000000Z"
	// maxEvidenceBytes is the table's CHECK on the stored document (8 MiB, about 120 000 items).
	maxEvidenceBytes = 8 << 20

	// cascadeAuditAction is the one audit row of a completed or superseded cascade.
	cascadeAuditAction = "identity.principal.deprovision_cascade"
	cascadeAuditActor  = "service:deprovision-cascade"
	// unsignedKeyID is the audit row's key id of evidence completed without a signer (local only).
	unsignedKeyID = "unsigned"
)

// EvidenceItem is one row the cascade acted on and its result.
type EvidenceItem struct {
	ID     string `json:"id"`
	Result string `json:"result"`
}

// Evidence is the cascade's evidence document: ids and result words only, no names.
type Evidence struct {
	Version          string  `json:"version"`
	CascadeID        string  `json:"cascade_id"`
	TenantID         string  `json:"tenant_id"`
	SCIMPrincipalID  string  `json:"scim_principal_id"`
	LoginPrincipalID *string `json:"login_principal_id"`
	DeactivatedAt    string  `json:"deactivated_at"`
	CompletedAt      string  `json:"completed_at"`
	Outcome          string  `json:"outcome"`
	SessionsRevoked  int     `json:"sessions_revoked"`
	// Steps maps each step name to its items ordered by id; an empty object when superseded.
	Steps map[string][]EvidenceItem `json:"steps"`
}

// evidenceTime is t in the document's layout (UTC, microseconds).
func evidenceTime(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format(evidenceTimeLayout)
}

// canonicalEvidence is the canonical JSON of e (policyversion's canonical form: sorted keys, no
// white space), bounded by the table's 8 MiB CHECK rather than the overlay bound.
func canonicalEvidence(e Evidence) ([]byte, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("deprovision evidence: encode: %w", err)
	}
	return policyversion.CanonicalJSONWithin(raw, maxEvidenceBytes, maxEvidenceBytes)
}

// sealed is a canonical document with its digest and, when signed, its signature and key id.
type sealed struct {
	canonical        []byte
	digest           string
	signature, keyID string
}

// seal digests canonical and signs it with the dedicated evidence key. A nil signer gives
// unsigned evidence (the worker allows that only in local); a signer error is returned and
// nothing is sealed (never unsigned evidence for a failing key).
func seal(signer *decisionlog.VerdictSigner, canonical []byte) (sealed, error) {
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	s := sealed{canonical: canonical, digest: digest}
	if signer == nil {
		return s, nil
	}
	signature, err := signer.SignBytes(EvidenceDomain, canonical)
	if err != nil {
		return sealed{}, fmt.Errorf("deprovision evidence: sign: %w", err)
	}
	s.signature, s.keyID = signature, signer.KeyID()
	return s, nil
}

// cascadeDigest is the lowercase hex SHA-256 of s (the audit row carries no id).
func cascadeDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// appendCascadeAudit writes the cascade's one audit row in the completing transaction: the
// SHA-256 of the SCIM principal id, the evidence digest, the key id (or "unsigned"), the outcome
// and the counts, all strings, no id.
func appendCascadeAudit(ctx context.Context, tx *sql.Tx, ev Evidence, s sealed, requestID, traceID string, at time.Time) error {
	keyID := s.keyID
	if keyID == "" {
		keyID = unsignedKeyID
	}
	payload := map[string]string{
		"principal_sha256": cascadeDigest(ev.SCIMPrincipalID),
		"evidence_sha256":  s.digest,
		"key_id":           keyID,
		"outcome":          ev.Outcome,
		"sessions_revoked": strconv.Itoa(ev.SessionsRevoked),
	}
	for step, items := range ev.Steps {
		payload[step] = strconv.Itoa(len(items))
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: ev.TenantID, OccurredAt: at, Actor: cascadeAuditActor, Action: cascadeAuditAction, Resource: "principal",
		Outcome: ev.Outcome, RequestID: requestID, TraceID: traceID, PolicyBundle: "unbound", Payload: raw,
	})
	return err
}
