package policystudio

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// AmendDraftTx is how another governance module (the Policy Advisor) adds to the tenant's
// policy draft inside its own tenant-bound write transaction, so that the amendment and that
// module's own row are committed together or not at all. It never commits or rolls back tx.
//
// The draft is the tenant's most recently changed draft in state 'draft'. When there is none,
// one is started from the tenant's current version, or from templateID's default overlay when
// nothing is published. The current version is copied only when it is usable: this service
// needs the public key for that (WithVerifier), and a current version that does not verify is
// 412 current_version_unverified, with nothing written.
//
// amend receives the draft's template id and canonical overlay and returns the overlay to
// store. That overlay is held to exactly what UpdateDraft requires: it must satisfy the
// template's schema and list keys (412 overlay_invalid with pointers otherwise); the digests
// are recomputed, the revision advances and the stored test run stops being current. One audit
// row and one outbox event are written under key, the event's idempotency key, which must be
// unique in the tenant. An amend that changes nothing writes nothing to an existing draft.
//
// The caller is checked here as for any draft write, from the actor the bridge bound: pack,
// agent.manage, a human principal. Nothing is proposed, published or filed.
func (s *Service) AmendDraftTx(ctx context.Context, tx *sql.Tx, key, templateID string,
	amend func(templateID string, overlay json.RawMessage) (json.RawMessage, error)) (string, error) {
	if !s.enabled(ctx) {
		return "", ErrNotFound
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return "", ErrUnauthenticated
	}
	actor, ok := actorFrom(ctx)
	if !ok {
		return "", ErrUnauthenticated
	}
	if !rbac.Allowed(actor.Role, draftAction) {
		return "", ErrForbidden
	}
	if actor.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER {
		return "", reasonErr(ErrForbidden, ReasonHumanOnly)
	}
	if tx == nil || amend == nil || !safeKey.MatchString(key) || keyLeak.MatchString(key) {
		return "", ErrInvalid
	}
	// One amendment of a tenant at a time: two of them never start two drafts.
	if err := lock(ctx, tx, scope.TenantID+":policy:amend"); err != nil {
		return "", ErrUnavailable
	}
	row, err := scanDraft(tx.QueryRowContext(ctx, `SELECT `+draftColumns+` FROM policy_drafts WHERE state = 'draft'
		ORDER BY updated_at DESC, id LIMIT 1 FOR UPDATE`))
	existing := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", ErrUnavailable
	}
	var base content
	if existing {
		base, err = derive(row.TemplateID, row.Overlay)
	} else {
		latest, hasLatest, lerr := latestVersion(ctx, tx)
		if lerr != nil {
			return "", ErrUnavailable
		}
		row = draftRow{BaseVersion: latest.Version, CreatedBy: actor.PrincipalID, UpdatedBy: actor.PrincipalID}
		if hasLatest {
			// Nothing is copied from a row that does not verify (a service without the public
			// key cannot verify any).
			if !usable(s.verifier, latest) {
				return "", reasonErr(ErrPrecondition, ReasonCurrentUnverified)
			}
			base, err = derive(latest.TemplateID, latest.Overlay)
		} else if tpl, terr := policytemplates.Get(templateID); terr != nil {
			err = terr
		} else {
			base, err = derive(tpl.ID, tpl.DefaultOverlay)
		}
	}
	if err != nil {
		return "", overlayErr(ErrPrecondition, nil, err)
	}
	amended, err := amend(base.Template.ID, base.Overlay)
	if err != nil {
		return "", err
	}
	canonical, violations, err := base.Template.Validate(amended)
	if err != nil {
		return "", overlayErr(ErrPrecondition, violations, err)
	}
	source, err := derive(base.Template.ID, canonical)
	if err != nil {
		return "", ErrUnavailable
	}
	hash := requestHash("amend", actor.PrincipalID, key)
	if !existing {
		if err = s.newDraft(ctx, tx, scope, &row, source, []byte("[]"), s.clock()); err != nil {
			return "", storeErr(err)
		}
		return row.ID, s.emit(ctx, tx, scope, actor, row.CreatedAt, ActionDraftCreate, resourceDraft, "success", row.ID, EventDraftCreated, key, amendData(row, hash, key))
	}
	if source.OverlayDigest == row.OverlayDigest {
		return row.ID, nil
	}
	now := s.clock()
	// Amended content is no longer an earlier version's content.
	row.TemplateDigest, row.Overlay, row.OverlayDigest, row.ContentDigest, row.SourceVersion = source.Template.Digest, source.Overlay, source.OverlayDigest, source.ContentDigest, 0
	if err = updateContent(ctx, tx, row, actor.PrincipalID, now); err != nil {
		return "", storeErr(err)
	}
	row.Revision, row.UpdatedBy, row.UpdatedAt = row.Revision+1, actor.PrincipalID, now
	return row.ID, s.emit(ctx, tx, scope, actor, now, ActionDraftUpdate, resourceDraft, "success", row.ID, EventDraftUpdated, key, amendData(row, hash, key))
}

// originPattern is a module name as an amendment key's namespace spells it.
var originPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// amendData is draftData for an amendment: its audit row and event also say which
// module the edit came from (origin, the namespace of the key: "policy-advisor" for a Policy
// Advisor conversion, "other" for a key without one) and carry AmendKeyDigest(key), which that
// module's own audit row repeats. Neither carries the key itself (it may hold an identifier).
func amendData(row draftRow, hash, key string) map[string]string {
	data := draftData(row, hash)
	data["origin"] = "other"
	if namespace, _, ok := strings.Cut(key, ":"); ok && originPattern.MatchString(namespace) {
		data["origin"] = namespace
	}
	data["origin_key_sha256"] = AmendKeyDigest(key)
	return data
}

// AmendKeyDigest is the digest of an amendment key both audit rows of the edit carry.
func AmendKeyDigest(key string) string { return digestOf("amend-key:" + key) }
