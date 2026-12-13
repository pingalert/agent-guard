package compliance

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// canonical is the byte string the manifest digest covers: encoding/json of Body.
func canonical(b Body) ([]byte, error) { return json.Marshal(b) }

// seal computes the manifest digest and the (optional) signature of a body.
func seal(b Body, signer *decisionlog.VerdictSigner) (Report, error) {
	raw, err := canonical(b)
	if err != nil {
		return Report{}, err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	sig, err := signReport(signer, raw)
	if err != nil {
		return Report{}, err
	}
	return Report{Body: b, ManifestSHA256: digest, Signature: sig}, nil
}

// SignatureDomain separates a report signature from every other thing the verdict key signs.
const SignatureDomain = "ent-harness/compliance-report/v1"

// signReport is the single hook for the verdict key: it signs the canonical JSON that
// manifest_sha256 hashes through SignBytes, and returns nil only when no signer is configured.
func signReport(signer *decisionlog.VerdictSigner, canonicalJSON []byte) (*Signature, error) {
	if signer == nil {
		return nil, nil
	}
	v, err := signer.SignBytes(SignatureDomain, canonicalJSON)
	if err != nil {
		return nil, err
	}
	return &Signature{KeyID: signer.KeyID(), Algorithm: "ed25519", Value: v}, nil
}

// outcomeOrder fixes the outcome keys every report carries.
var outcomeOrder = []string{"allowed", "denied", "failed", "flagged"}

// scopeOrder fixes the kill scopes every report carries.
var scopeOrder = []string{"agent_version", "agent", "tool", "purpose", "tenant"}

// WriteCSV renders a report as section,name,value rows: the same facts as the JSON, flat.
func WriteCSV(w *csv.Writer, r Report) error {
	rows := [][]string{
		{"section", "name", "value"},
		{"report", "version", r.Version},
		{"report", "tenant_id", r.TenantID},
		{"window", "from", r.Window.From.UTC().Format(time.RFC3339Nano)},
		{"window", "to", r.Window.To.UTC().Format(time.RFC3339Nano)},
		{"decisions", "total", i64(r.Decisions.Total)},
	}
	for _, k := range outcomeOrder {
		rows = append(rows, []string{"decisions", k, i64(r.Decisions.ByOutcome[k])})
	}
	rows = append(rows,
		[]string{"approvals", "granted", i64(r.Approvals.Granted)},
		[]string{"approvals", "refused", i64(r.Approvals.Refused)},
		[]string{"approvals", "expired", i64(r.Approvals.Expired)},
		[]string{"kill_events", "total", i64(r.KillEvents.Total)})
	for _, k := range scopeOrder {
		rows = append(rows, []string{"kill_events", k, i64(r.KillEvents.ByScope[k])})
	}
	rows = append(rows,
		[]string{"attestation_failures", "total", i64(r.AttestationFailures)},
		[]string{"audit_chain", "ok", strconv.FormatBool(r.AuditChain.OK)},
		[]string{"audit_chain", "events", i64(r.AuditChain.Events)},
		[]string{"audit_chain", "head_hash", r.AuditChain.Head},
		[]string{"audit_chain", "broken_at_sequence", i64(r.AuditChain.BrokenA)},
		[]string{"audit_chain", "reason", r.AuditChain.Reason},
		[]string{"evidence_index", "source", r.EvidenceIndex.Source},
		[]string{"evidence_index", "source_sha256", r.EvidenceIndex.SourceSHA256})
	for _, e := range r.EvidenceIndex.Rows {
		name := e.Gate + "/" + e.Key
		for _, env := range [][2]string{{"development", e.Development}, {"staging", e.Staging}, {"hybrid-dp", e.HybridDP}, {"production", e.Production}} {
			rows = append(rows, []string{"evidence_index", name + "/" + env[0], env[1]})
		}
	}
	sig := ""
	if r.Signature != nil {
		sig = r.Signature.Value
	}
	rows = append(rows, []string{"manifest", "manifest_sha256", r.ManifestSHA256}, []string{"manifest", "signature", sig})
	if err := w.WriteAll(rows); err != nil {
		return err
	}
	return w.Error()
}

func i64(n int64) string { return strconv.FormatInt(n, 10) }
