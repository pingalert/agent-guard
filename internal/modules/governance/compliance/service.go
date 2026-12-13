package compliance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	capability     = "audit.read"
	actionExport   = "audit.read"
	resourceReport = "compliance_report"
)

// Actor is the authenticated caller, bound by the composition root's bridge.
type Actor struct {
	PrincipalID string
	Role        string
	RequestID   string
	TraceID     string
}

type actorKey struct{}

// WithActor binds the authenticated caller to the request context.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

func actorFrom(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorKey{}).(Actor)
	if !ok || a.Role == "" || !types.Valid(types.PrincipalID(a.PrincipalID)) || !types.Valid(types.PrincipalID(a.RequestID)) {
		return Actor{}, false
	}
	return a, true
}

// Service builds reports in the tenant bound to the request context.
type Service struct {
	db       *sql.DB
	audit    audit.AuditWriter
	enabled  func(context.Context) bool
	clock    func() time.Time
	evidence EvidenceIndex
	chainCap int
	signer   *decisionlog.VerdictSigner
	keyring  *decisionlog.VerdictKeyring
}

// Option configures a Service.
type Option func(*Service)

// WithPack sets the per-tenant gate. Without it every request is ErrNotFound.
func WithPack(enabled func(context.Context) bool) Option {
	return func(s *Service) { s.enabled = enabled }
}

// WithSigner sets the verdict key that signs reports; without it the signature is null.
func WithSigner(k *decisionlog.VerdictSigner) Option { return func(s *Service) { s.signer = k } }

// WithKeyring sets the verdict public keyring that VerifyRoute checks signatures against. Without
// it the signer's own key is the only key (a one-key keyring); without a signer too, nothing is signed.
func WithKeyring(k *decisionlog.VerdictKeyring) Option { return func(s *Service) { s.keyring = k } }

// WithClock replaces the clock (tests).
func WithClock(c func() time.Time) Option {
	return func(s *Service) {
		if c != nil {
			s.clock = c
		}
	}
}

// WithChainCap replaces the audit-chain row cap (tests).
func WithChainCap(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.chainCap = n
		}
	}
}

// WithEvidence replaces the embedded evidence index snapshot (tests).
func WithEvidence(idx EvidenceIndex) Option { return func(s *Service) { s.evidence = idx } }

// NewService builds the service over db, the tenancy_app pool.
func NewService(db *sql.DB, opts ...Option) *Service {
	s := &Service{db: db, clock: func() time.Time { return time.Now().UTC() }, chainCap: MaxChainEvents}
	if idx, err := Snapshot(); err == nil {
		s.evidence = idx
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) authorize(ctx context.Context) (tenancy.Scope, Actor, error) {
	if s == nil || s.enabled == nil || !s.enabled(ctx) {
		return tenancy.Scope{}, Actor{}, ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	a, ok := actorFrom(ctx)
	if !ok {
		return tenancy.Scope{}, Actor{}, ErrUnauthenticated
	}
	if !rbac.Allowed(a.Role, capability) {
		return scope, a, ErrForbidden
	}
	return scope, a, nil
}

// window resolves the requested bounds: neither given is the last DefaultRange; one given
// puts the other DefaultRange away (a To in the future is clamped to now).
func window(from, to time.Time, now time.Time) (Window, error) {
	switch {
	case from.IsZero() && to.IsZero():
		to = now
		from = to.Add(-DefaultRange)
	case from.IsZero():
		from = to.Add(-DefaultRange)
	case to.IsZero():
		to = now
	}
	if to.After(now) {
		to = now
	}
	w := Window{From: from.UTC(), To: to.UTC()}
	if !w.To.After(w.From) {
		return Window{}, ErrInvalid
	}
	if w.To.Sub(w.From) > MaxRange {
		return Window{}, ErrRangeTooLarge
	}
	return w, nil
}

func (s *Service) begin(ctx context.Context) (*sql.Tx, error) {
	if s.db == nil {
		return nil, ErrUnavailable
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err = tenancy.BindTx(ctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, ErrUnavailable
	}
	return tx, nil
}

// appendAudit appends the export's audit row in tx and commits it. Payloads carry counts and
// the format only, never ids or values.
func (s *Service) appendAudit(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, a Actor, now time.Time, outcome string, payload map[string]string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + a.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{TenantID: scope.TenantID, OccurredAt: now, Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionExport, Resource: resourceReport, Outcome: outcome, RequestID: a.RequestID, TraceID: a.TraceID, PolicyBundle: rbac.BundleID(), Payload: raw}); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Refuse audits a refusal (forbidden or invalid argument) of an authenticated caller. It is
// best effort in what it returns: the caller's answer is the original error.
func (s *Service) refuse(ctx context.Context, scope tenancy.Scope, a Actor, reason string) {
	tx, err := s.begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	_ = s.appendAudit(ctx, tx, scope, a, s.clock().UTC(), "denied", map[string]string{"reason": reason})
}

// Report builds the report for [from, to) (zero values are defaulted) and audits the export.
// format only labels the audit row; rendering is the handler's.
func (s *Service) Report(ctx context.Context, from, to time.Time, format string) (Report, error) {
	scope, a, err := s.authorize(ctx)
	if err != nil {
		return Report{}, err
	}
	now := s.clock().UTC()
	w, err := window(from, to, now)
	if err != nil {
		s.refuse(ctx, scope, a, "invalid_window")
		return Report{}, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = tx.Rollback() }()
	body, err := gather(ctx, tx, scope.TenantID, w, s.chainCap)
	if err != nil {
		return Report{}, ErrUnavailable
	}
	body.EvidenceIndex = s.evidence
	if body.EvidenceIndex.Rows == nil {
		body.EvidenceIndex.Rows = []EvidenceRow{}
	}
	report, err := seal(body, s.signer)
	if err != nil {
		return Report{}, ErrUnavailable
	}
	if err = s.appendAudit(ctx, tx, scope, a, now, "allowed", map[string]string{
		"format": format, "decisions": strconv.FormatInt(body.Decisions.Total, 10), "chain_ok": strconv.FormatBool(body.AuditChain.OK),
		"window_from": w.From.Format(time.RFC3339), "window_to": w.To.Format(time.RFC3339),
	}); err != nil {
		return Report{}, err
	}
	return report, nil
}

// Verify checks a report the server returned earlier (decoded from the posted JSON): its body must hash to its
// manifest_sha256, and its signature must verify over the canonical body with the verdict public keyring.
// The key's not_after is held against the end of the report's window. It audits one export-class row that
// carries the outcome only, never report content. A caller without audit.read is ErrForbidden.
func (s *Service) Verify(ctx context.Context, raw []byte) (Verification, error) {
	scope, a, err := s.authorize(ctx)
	if err != nil {
		return Verification{}, err
	}
	ring := s.keyring
	if ring == nil && s.signer != nil {
		ring = decisionlog.OneKeyVerdictKeyring(s.signer.PublicKey())
	}
	posted, v, err := verifyPosted(raw, ring)
	if err == nil && v.Reason != ReasonInvalidBody && posted.TenantID != scope.TenantID {
		v = Verification{KeyID: v.KeyID, Reason: ReasonTenantMismatch} // another tenant's report is not this tenant's to check
	}
	if err != nil {
		return Verification{}, ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return Verification{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.appendAudit(ctx, tx, scope, a, s.clock().UTC(), "allowed", map[string]string{"operation": "verify", "valid": strconv.FormatBool(v.Valid), "reason": v.Reason}); err != nil {
		return Verification{}, err
	}
	return v, nil
}

// verifyReport checks r over its own canonical body against ring; nothing is rebuilt or signed.
func verifyReport(r Report, ring *decisionlog.VerdictKeyring) (Verification, error) {
	out := Verification{}
	if r.Signature != nil {
		out.KeyID = r.Signature.KeyID
	}
	raw, err := canonical(r.Body)
	if err != nil {
		return Verification{}, err
	}
	sum := sha256.Sum256(raw)
	switch {
	case r.Signature == nil:
		out.Reason = ReasonUnsigned
	case hex.EncodeToString(sum[:]) != r.ManifestSHA256:
		out.Reason = ReasonManifestMismatch
	default:
		out.Reason = ring.VerifyBytes(SignatureDomain, raw, r.Signature.KeyID, r.Signature.Value, r.Window.To)
		out.Valid = decisionlog.VerdictValid(out.Reason)
	}
	return out, nil
}

// ReasonInvalidBody: the posted JSON is not the document the server returned.
const ReasonInvalidBody = "invalid_body"

// verifyPosted verifies the document an auditor posted, and answers valid only for that exact document. The
// posted bytes are decoded into Report and encoded again the way the server encoded the report it returned;
// whitespace aside, the two must be identical. A member the schema does not hold, a duplicate or case-variant
// key (encoding/json keeps the last and matches names without regard to case) and anything else a reader could
// take for a claim no signature covers therefore fails as invalid_body. The signature's algorithm must be
// ed25519, the only one the verdict key signs with.
func verifyPosted(raw []byte, ring *decisionlog.VerdictKeyring) (Report, Verification, error) {
	var posted Report
	if err := json.Unmarshal(raw, &posted); err != nil {
		return Report{}, Verification{}, ErrInvalid
	}
	var compact bytes.Buffer
	reencoded, err := json.Marshal(posted)
	if err != nil || json.Compact(&compact, raw) != nil {
		return Report{}, Verification{}, ErrInvalid
	}
	if !bytes.Equal(compact.Bytes(), reencoded) {
		v := Verification{Reason: ReasonInvalidBody}
		if posted.Signature != nil {
			v.KeyID = posted.Signature.KeyID
		}
		return posted, v, nil
	}
	if posted.Signature != nil && posted.Signature.Algorithm != "ed25519" {
		return posted, Verification{KeyID: posted.Signature.KeyID, Reason: decisionlog.VerdictInvalid}, nil
	}
	v, err := verifyReport(posted, ring)
	return posted, v, err
}
