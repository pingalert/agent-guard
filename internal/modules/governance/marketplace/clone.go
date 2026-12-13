package marketplace

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Compose submits a composite AgentVersion as a pending listing built from approved
// listings only. Each component's version pin (artifact digest) is copied at compose
// time and signed as part of the composite's statement.
func (s *Service) Compose(ctx context.Context, in ComposeInput) (Listing, error) {
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.compose")
	defer span.End()
	if in.ComponentListingIDs == nil {
		in.ComponentListingIDs = []string{}
	}
	return s.submit(ctx, KindComposite, in.AgentID, in.AgentVersionID, in.SBOM, in.ComponentListingIDs)
}

// pinOf is the version a clone creates: exactly the listing's pinned digests. There is
// no path from a clone to the source agent's current or latest version.
func pinOf(c Clone) agent.VersionInput {
	return agent.VersionInput{ArtifactDigest: c.ArtifactDigest, ConfigDigest: c.ConfigDigest}
}

// cloneAgentInput copies the listing's snapshot of the agent profile; the new agent's
// qualify eligibility is left to the registry's default for its attachment mode.
func cloneAgentInput(l Listing, c Clone) agent.AgentInput {
	return agent.AgentInput{Name: c.Name, Origin: l.Origin, AttachmentMode: l.AttachmentMode, ControlMode: l.ControlMode,
		ObservationTraces: l.ObservationTraces, SponsorPrincipalID: c.SponsorPrincipalID}
}

func validateCloneInput(in CloneInput) (CloneInput, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 256 || !types.Valid(in.SponsorPrincipalID) {
		return CloneInput{}, ErrInvalid
	}
	return CloneInput{Name: name, SponsorPrincipalID: in.SponsorPrincipalID}, nil
}

// Clone copies an approved listing into a new agent in the caller's tenant whose only
// AgentVersion carries the listing's pin. It is a catalog write: nothing is invoked or run.
//
// It runs in three idempotent phases so a retry with the same key resumes safely:
// reserve (a pending clone row binds the key to the request hash and copies the pin),
// registry (agent + version created with registry keys derived from the clone id),
// complete (compare-and-set to completed with the audit row and event). The database
// rejects completing a clone whose version digests differ from the reserved pin.
func (s *Service) Clone(ctx context.Context, listingID string, in CloneInput) (Clone, error) {
	ctx, span := s.tracer.Start(ctx, "marketplace.listing.clone")
	defer span.End()
	scope, actor, err := s.authorize(ctx, capability, true)
	if err != nil {
		return Clone{}, err
	}
	in, err = validateCloneInput(in)
	if err != nil {
		return Clone{}, err
	}
	if !validID(listingID) {
		return Clone{}, ErrNotFound
	}
	hash := requestHash("listing.clone", listingID, in)
	lockKey := scope.TenantID + ":" + actor.IdempotencyKey

	// Phase 1: reserve.
	tx, err := s.store.begin(ctx, true, lockKey)
	if err != nil {
		return Clone{}, err
	}
	defer tx.rollback()
	if _, err = replayed(tx, actor.IdempotencyKey, eventCloned, hash); err != nil {
		return Clone{}, err
	}
	clone, gotHash, err := tx.cloneByKey(actor.IdempotencyKey)
	switch {
	case err == nil && gotHash != hash:
		return Clone{}, ErrConflict
	case err == nil && clone.State == CloneStateCompleted:
		return clone, tx.commit()
	case err != nil && !errors.Is(err, ErrNotFound):
		return Clone{}, storeErr(err)
	}
	listing, err := tx.listing(listingID)
	if err != nil {
		return Clone{}, storeErr(err)
	}
	if clone.ID == "" {
		if listing.State != StateApproved {
			return Clone{}, ErrNotApproved
		}
		id, err := s.newID()
		if err != nil {
			return Clone{}, err
		}
		clone = Clone{ID: id, TenantID: types.TenantID(scope.TenantID), ListingID: listingID, ArtifactDigest: listing.ArtifactDigest,
			ConfigDigest: listing.ConfigDigest, State: CloneStatePending, CreatedAt: s.clock(), Name: in.Name, SponsorPrincipalID: in.SponsorPrincipalID}
		if err = tx.insertClone(clone, actor.IdempotencyKey, hash); err != nil {
			return Clone{}, storeErr(err)
		}
	}
	if err = tx.commit(); err != nil {
		return Clone{}, err
	}

	// Phase 2: registry writes, keyed by the clone id so a resumed clone replays them.
	created, err := s.registry.Create(registryContext(ctx, actor, "marketplace-clone:"+clone.ID+":agent"), cloneAgentInput(listing, clone))
	if err != nil {
		return Clone{}, registryErr(err)
	}
	version, err := s.registry.CreateVersion(registryContext(ctx, actor, "marketplace-clone:"+clone.ID+":version"), created.ID, pinOf(clone))
	if err != nil {
		return Clone{}, registryErr(err)
	}
	if version.AgentID != created.ID || version.ArtifactDigest != clone.ArtifactDigest || version.ConfigDigest != clone.ConfigDigest {
		return Clone{}, ErrUnavailable
	}

	// Phase 3: complete.
	tx, err = s.store.begin(ctx, true, lockKey)
	if err != nil {
		return Clone{}, err
	}
	defer tx.rollback()
	now := s.clock()
	won, err := tx.completeClone(clone.ID, created.ID, version.ID, now)
	if err != nil {
		return Clone{}, storeErr(err)
	}
	if !won {
		current, err := tx.cloneByID(clone.ID)
		if err != nil || current.State != CloneStateCompleted {
			return Clone{}, ErrUnavailable
		}
		return current, tx.commit()
	}
	if err = tx.emit(ctx, record{scope: scope, actor: actor, now: now, action: "agp.marketplace.listing.clone", resourceType: "marketplace_clone",
		resourceID: clone.ID, eventType: eventCloned, data: map[string]string{
			"state": CloneStateCompleted, "artifact_digest": clone.ArtifactDigest, "config_digest": clone.ConfigDigest, "request_sha256": hash,
		}}); err != nil {
		return Clone{}, err
	}
	clone.AgentID, clone.AgentVersionID, clone.State, clone.CompletedAt = &created.ID, &version.ID, CloneStateCompleted, &now
	return clone, tx.commit()
}
