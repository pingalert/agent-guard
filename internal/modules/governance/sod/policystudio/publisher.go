package policystudio

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// publisherActor is the audit actor of a publish: the execute step is not a person. The two
// people behind a version are on its row (published_by, approved_by).
const publisherActor = "service:policy-publisher"

// PublisherOption configures a Publisher.
type PublisherOption func(*Publisher)

// WithSigner supplies the in-process policy signing key. Without it every publish is refused
// with signing_unavailable (fail closed): the change request ends failed, the draft is
// reopened, and no version is written. The key's public half is what the publisher verifies
// stored versions with (fails).
func WithSigner(s *policyversion.Signer) PublisherOption {
	return func(p *Publisher) {
		p.signer, p.verifier = s, nil
		if s.KeyID() == "" {
			return
		}
		if v, err := policyversion.NewVerifier(s.Public()); err == nil {
			p.verifier = v
		}
	}
}

// WithPublicKeys supplies every policy public key the installation trusts (the worker's
// WORKER_POLICY_PUBLIC_KEY_FILE, the same file as control-api's and the gateway's),.
// With it the publisher verifies the signature of every stored version it checks, whatever key
// signed it, and a row that names a key outside the file fails, exactly as at the control plane
// and the gateway. Without it the publisher trusts only its own signing key and holds a row
// signed with another key to its digests.
func WithPublicKeys(v *policyversion.Verifier) PublisherOption {
	return func(p *Publisher) { p.keyring = v }
}

// WithPublisherPack supplies the agp.policy entitlement check of the tenant; without it, or
// with the pack off, every publish is refused.
func WithPublisherPack(enabled func(context.Context) bool) PublisherOption {
	return func(p *Publisher) { p.pack = enabled }
}

// Publisher is the execute step of an approved policy_change with target policy_overlay
// (sod.OverlayPublisher). It runs in the process that runs the maker-checker workflow's
// activities, inside the change request's execute transaction: it re-checks the draft the
// request names, signs the tenant's next version and inserts it, and marks the draft
// published, or it does none of that.
type Publisher struct {
	signer *policyversion.Signer
	// verifier trusts the signer's own public key and no other.
	verifier *policyversion.Verifier
	// keyring trusts every installation key (WithPublicKeys); nil when none was supplied.
	keyring *policyversion.Verifier
	pack    func(context.Context) bool
	audit   audit.AuditWriter
	outbox  events.OutboxWriter
}

// NewPublisher builds the publisher.
func NewPublisher(opts ...PublisherOption) *Publisher {
	p := &Publisher{}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

var _ sod.OverlayPublisher = (*Publisher)(nil)

// fails is the publisher's own check of a stored version row, with what this process holds.
// The overlay digest and the content digest are recomputed for every row. With the
// installation's public keys (WithPublicKeys) the signature is verified whatever key signed
// the row, and only a verified row passes. Without them the signature is verified when the row
// names this process's signing key, and a row that names another key (one that was rotated
// out) is held to its digests here; the check with every trusted key is then the control
// plane's, made when a change is proposed and whenever a version is copied.
func (p *Publisher) fails(v versionRow) bool {
	if p.keyring != nil {
		return signatureStatus(p.keyring, v) != SignatureVerified
	}
	switch signatureStatus(p.verifier, v) {
	case SignatureVerified, SignatureUnknownKey:
		return false
	default:
		return true
	}
}

// overlayPayload is the validated payload of a policy_overlay change request.
type overlayPayload struct {
	action, templateID, templateDigest, draftID, contentDigest string
	baseVersion, sourceVersion                                 int
	// toldUnverified: the summary the approver read opens with SummaryCurrentUnverified.
	toldUnverified bool
}

func parseOverlayPayload(payload map[string]any) (overlayPayload, bool) {
	text := func(key string) string { v, _ := payload[key].(string); return v }
	number := func(key string) (int, bool) {
		v, ok := payload[key].(float64)
		if !ok || v != float64(int(v)) || v < 0 || v > policyversion.MaxVersion {
			return 0, false
		}
		return int(v), true
	}
	p := overlayPayload{action: text("action"), templateID: text("template_id"), templateDigest: "sha256:" + text("template_digest"),
		draftID: text("draft_id"), contentDigest: "sha256:" + text("content_digest"),
		toldUnverified: strings.HasPrefix(text("summary"), SummaryCurrentUnverified)}
	var okBase, okSource bool
	p.baseVersion, okBase = number("base_version")
	p.sourceVersion, okSource = number("source_version")
	if text("target") != sod.TargetPolicyOverlay || (p.action != sod.OverlayPublish && p.action != sod.OverlayRollback) || !okBase || !okSource ||
		!policyversion.ValidTemplateID(p.templateID) || !policyversion.ValidDigest(p.templateDigest) || !policyversion.ValidDigest(p.contentDigest) ||
		!validUUID(p.draftID) || (p.action == sod.OverlayRollback) != (p.sourceVersion >= 1) {
		return overlayPayload{}, false
	}
	return p, true
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	s := hex.EncodeToString(buf)
	if strings.Trim(s, "0") == "" {
		return "", errors.New("zero id")
	}
	return s, nil
}

// DraftExists reports whether the draft a policy_overlay change request names exists (the
// sod.OverlayDraftChecker the decision transaction asks before it approves). A payload that does
// not parse names no draft.
func (p *Publisher) DraftExists(ctx context.Context, tx *sql.Tx, change sod.ChangeRequest) (bool, error) {
	payload, ok := parseOverlayPayload(change.Payload)
	if !ok {
		return false, nil
	}
	_, err := draftByID(ctx, tx, payload.draftID, false)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

var _ sod.OverlayDraftChecker = (*Publisher)(nil)

// DraftChecker is the read-only sod.OverlayDraftChecker for a process that serves the decision
// routes but never publishes (control-api): it holds no signer and no publisher.
type DraftChecker struct{}

// DraftExists is Publisher.DraftExists without a Publisher.
func (DraftChecker) DraftExists(ctx context.Context, tx *sql.Tx, change sod.ChangeRequest) (bool, error) {
	return (*Publisher)(nil).DraftExists(ctx, tx, change)
}

var _ sod.OverlayDraftChecker = DraftChecker{}

// PublishOverlay implements sod.OverlayPublisher. It returns true only after the version row
// and the draft's published state are written in tx. A refusal (false, nil) writes the audit
// row of the refusal and, when the draft is the one this change request proposed, returns it
// to editing with the reason; it never writes a version. An error means nothing it wrote may
// be kept (the caller rolls the transaction back and records the failure in another).
func (p *Publisher) PublishOverlay(ctx context.Context, tx *sql.Tx, change sod.ChangeRequest, at time.Time) (bool, error) {
	if p == nil || tx == nil {
		return false, ErrUnavailable
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != change.TenantID || change.Kind != sod.KindPolicyChange || change.State != sod.StateApproved ||
		change.CheckerPrincipalID == nil || *change.CheckerPrincipalID == change.MakerPrincipalID || !validUUID(change.ID) {
		return false, ErrPrecondition
	}
	at = at.UTC().Truncate(time.Microsecond)
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return false, ErrUnavailable
	}
	traceID, err1 := randomHex(16)
	spanID, err2 := randomHex(8)
	if err1 != nil || err2 != nil {
		return false, ErrUnavailable
	}
	record := func(outcome, eventType string, data map[string]string) error {
		return emit(ctx, tx, p.audit, p.outbox, scope.TenantID, publisherActor, requestID, traceID, spanID, at, ActionPublish, resourceVersion,
			outcome, change.ID, eventType, "policy-publish:"+change.ID, data)
	}
	// refuse records why nothing was published. bound says the draft is the one this change
	// request proposed: only then is it touched.
	refuse := func(reason string, draft *draftRow) (bool, error) {
		data := map[string]string{"reason": reason, "payload_digest": change.PayloadDigest}
		if draft != nil {
			data["template_id"], data["content_digest"], data["draft_sha256"] = draft.TemplateID, draft.ContentDigest, digestOf(draft.ID)
			if err := reopenDraft(ctx, tx, draft.ID, reason, "", at); err != nil {
				return false, err
			}
		}
		if err := record("refused", "", data); err != nil {
			return false, err
		}
		return false, nil
	}
	payload, ok := parseOverlayPayload(change.Payload)
	if !ok {
		return refuse(RefusedPayload, nil)
	}
	if p.pack == nil || !p.pack(ctx) {
		return refuse(RefusedPackOff, nil)
	}
	draft, err := draftByID(ctx, tx, payload.draftID, true)
	if errors.Is(err, ErrNotFound) {
		return refuse(RefusedDraftMissing, nil)
	}
	if err != nil {
		return false, err
	}
	if draft.State != StateProposed || draft.ChangeRequestID.String != change.ID {
		// Another change request's draft, or one that was never marked proposed: left alone.
		return refuse(RefusedNotProposed, nil)
	}
	if p.signer == nil {
		return refuse(RefusedNoSigner, &draft)
	}
	// Nothing stored is trusted: the overlay is validated against the template this binary
	// ships and every digest is recomputed, then compared with the row and with what the
	// checker approved.
	source, err := derive(draft.TemplateID, draft.Overlay)
	if err != nil || source.Template.ID != payload.templateID || source.Template.Digest != draft.TemplateDigest || source.Template.Digest != payload.templateDigest {
		return refuse(RefusedTemplate, &draft)
	}
	if source.OverlayDigest != draft.OverlayDigest || source.ContentDigest != draft.ContentDigest || source.ContentDigest != payload.contentDigest ||
		draft.SourceVersion != payload.sourceVersion {
		return refuse(RefusedDraftChanged, &draft)
	}
	if !draft.RunPassed.Bool || draft.RunContent.String != draft.ContentDigest || draft.RunCases.String != draft.CasesDigest {
		return refuse(RefusedUntested, &draft)
	}
	if payload.action == sod.OverlayRollback {
		earlier, err := versionByNumber(ctx, tx, payload.sourceVersion)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return false, err
		}
		earlierDigest, derr := policyversion.OverlayDigest(earlier.Overlay)
		if err != nil || derr != nil || earlierDigest != source.OverlayDigest || earlier.TemplateID != source.Template.ID {
			return refuse(RefusedRollbackSource, &draft)
		}
		// The version this publish will say it republishes must still be what was signed.
		if p.fails(earlier) {
			return refuse(RefusedSourceUnverified, &draft)
		}
	}
	// Publishes of one tenant are serialised (the insert trigger takes the same lock), so the
	// number is the next one, with no gap and no duplicate.
	if err = lock(ctx, tx, versionLock(scope.TenantID)); err != nil {
		return false, err
	}
	latest, hasLatest, err := latestVersion(ctx, tx)
	if err != nil {
		return false, err
	}
	// The approver decided on the difference from base_version. Once another version has been
	// published that difference is no longer what this publish would do (it could undo the
	// other change), so the maker proposes again against the new current version.
	if latest.Version != payload.baseVersion {
		return refuse(RefusedBaseChanged, &draft)
	}
	// The current row is checked again here, as everything else is. Publishing over a current
	// version that fails the check is how a tenant is repaired, and it is allowed for exactly
	// the change requests whose approver was told: those proposed while the control plane
	// already found the row unverified, whose summary opens with SummaryCurrentUnverified. An
	// approval given for a plain diff from a row that has since stopped verifying publishes
	// nothing: the draft is reopened and proposing it again files a request that says so.
	if hasLatest && p.fails(latest) && !payload.toldUnverified {
		return refuse(RefusedCurrentUnverified, &draft)
	}
	row := versionRow{TenantID: scope.TenantID, Version: latest.Version + 1, TemplateID: source.Template.ID, TemplateDigest: source.Template.Digest,
		Overlay: source.Overlay, OverlayDigest: source.OverlayDigest, ContentDigest: source.ContentDigest, SigningKeyID: p.signer.KeyID(),
		ChangeRequestID: change.ID, DraftID: draft.ID, PublishedAt: at, PublishedBy: change.MakerPrincipalID, ApprovedBy: *change.CheckerPrincipalID}
	if payload.action == sod.OverlayRollback {
		row.SourceVersion = sql.NullInt64{Int64: int64(payload.sourceVersion), Valid: true}
	}
	if row.Signature, err = p.signer.Sign(row.signed()); err != nil {
		return false, ErrUnavailable
	}
	if err = insertVersion(ctx, tx, row); err != nil {
		return false, err
	}
	if err = markPublished(ctx, tx, draft.ID, row.Version, at); err != nil {
		return false, err
	}
	data := map[string]string{"version": strconv.Itoa(row.Version), "action": payload.action, "template_id": row.TemplateID,
		"template_digest": row.TemplateDigest, "overlay_digest": row.OverlayDigest, "content_digest": row.ContentDigest,
		"signing_key_id": row.SigningKeyID, "source_version": strconv.Itoa(payload.sourceVersion), "draft_sha256": digestOf(draft.ID),
		"payload_digest": change.PayloadDigest}
	if err = record("success", EventVersionPublished, data); err != nil {
		return false, err
	}
	return true, nil
}
