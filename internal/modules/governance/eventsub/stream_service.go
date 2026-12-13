package eventsub

import (
	"context"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	eventStreamResumed = "agp.event-subscription.stream-resumed"
	actionStreamResume = "agp.event_subscription.stream_resume"
)

// Stream returns the stream of an ocsf subscription of the tenant, active or deleted. An unknown or foreign
// subscription, or one that is not ocsf, is ErrNotFound.
func (s *Service) Stream(ctx context.Context, id string) (StreamStatus, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return StreamStatus{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return StreamStatus{}, ErrNotFound
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return StreamStatus{}, err
	}
	defer tx.Rollback()
	sub, err := subscriptionByID(ctx, tx, id)
	if err != nil {
		return StreamStatus{}, storeErr(err)
	}
	if !streamFormat(sub.Format) {
		return StreamStatus{}, ErrNotFound
	}
	status, err := streamStatus(ctx, tx, id)
	if err != nil {
		return StreamStatus{}, storeErr(err)
	}
	if sub.State != StateActive {
		status.NextAttemptAt = nil // a deleted subscription's stream never sends again
	}
	return status, commit(tx)
}

// ResumeStream sets the stream of an active ocsf subscription active again, untried and due now: at its
// cursor when fromEvent is "", else just before the tenant's audit row fromEvent (a rewind; never past the
// first row not yet delivered), with its audit row and event in the same transaction. It resumes a halted
// stream and rewinds an active one. A replay of the key returns the stream in its current state; a deleted,
// unknown or foreign subscription, or one that is not ocsf, is ErrNotFound.
func (s *Service) ResumeStream(ctx context.Context, id, fromEvent string) (StreamStatus, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return StreamStatus{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return StreamStatus{}, ErrNotFound
	}
	if fromEvent != "" && !types.Valid(types.PrincipalID(fromEvent)) {
		return StreamStatus{}, ErrInvalid
	}
	hash := requestHash("stream_resume", map[string]string{"id": id, "from_event": fromEvent})
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return StreamStatus{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return StreamStatus{}, err
		}
		status, err := streamStatus(ctx, tx, id)
		if err != nil {
			return StreamStatus{}, storeErr(err)
		}
		return status, commit(tx)
	}
	sub, err := subscriptionByID(ctx, tx, id)
	if err != nil {
		return StreamStatus{}, storeErr(err)
	}
	if sub.State != StateActive || !streamFormat(sub.Format) {
		return StreamStatus{}, ErrNotFound // a deleted subscription is never sent to again
	}
	was, cursor, err := resumeTarget(ctx, tx, id, fromEvent)
	if err != nil {
		return StreamStatus{}, storeErr(err)
	}
	if err = resumeStream(ctx, tx, id, cursor); err != nil {
		return StreamStatus{}, storeErr(err)
	}
	data := map[string]string{"event_types": strings.Join(sub.EventTypes, ","), "format": sub.Format,
		"endpoint_sha256": sha256Hex(sub.Endpoint), "request_sha256": hash, "previous_state": was,
		"cursor_sequence": strconv.FormatInt(cursor, 10)}
	if err = s.emit(ctx, tx, scope, actor, s.clock(), actionStreamResume, id, eventStreamResumed, data); err != nil {
		return StreamStatus{}, err
	}
	status, err := streamStatus(ctx, tx, id)
	if err != nil {
		return StreamStatus{}, storeErr(err)
	}
	return status, commit(tx)
}
