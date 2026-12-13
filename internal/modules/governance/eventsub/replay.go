package eventsub

import (
	"context"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	eventReplayed = "agp.event-subscription.replayed"
	actionReplay  = "agp.event_subscription.replay"

	// deliveriesPage is the most rows one deliveries read returns; maxReplay the most one replay queues.
	deliveriesPage = 100
	maxReplay      = 500
)

// ReplayResult is how many deliveries a replay queued (on a replay of the key, the count it recorded).
type ReplayResult struct {
	Replayed int `json:"replayed"`
}

// Deliveries returns a subscription's delivery log (active or deleted), lowest id first, after the
// delivery id after ("" from the start), at most deliveriesPage rows. An unknown or foreign subscription is
// ErrNotFound; a malformed after is ErrInvalid.
func (s *Service) Deliveries(ctx context.Context, id, after string) ([]Delivery, error) {
	scope, actor, err := s.authorize(ctx, false)
	if err != nil {
		return nil, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return nil, ErrNotFound
	}
	if after == "" {
		after = noCursor
	} else if !types.Valid(types.PrincipalID(after)) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, scope, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := subscriptionByID(ctx, tx, id); err != nil {
		return nil, storeErr(err)
	}
	list, err := listDeliveries(ctx, tx, id, after, deliveriesPage)
	if err != nil {
		return nil, storeErr(err)
	}
	return list, commit(tx)
}

// Replay queues a new pending delivery for each settled first delivery of an active subscription from the
// delivery id from on (at most maxReplay), with its audit row and event in the same transaction. A replay
// of the key returns the count it recorded; a deleted, unknown or foreign subscription is ErrNotFound.
func (s *Service) Replay(ctx context.Context, id, from string) (ReplayResult, error) {
	scope, actor, err := s.authorize(ctx, true)
	if err != nil {
		return ReplayResult{}, err
	}
	if !types.Valid(types.PrincipalID(id)) {
		return ReplayResult{}, ErrNotFound
	}
	if !types.Valid(types.PrincipalID(from)) {
		return ReplayResult{}, ErrInvalid
	}
	hash := requestHash("replay", map[string]string{"id": id, "from_cursor": from})
	tx, err := s.begin(ctx, scope, actor, true)
	if err != nil {
		return ReplayResult{}, err
	}
	defer tx.Rollback()
	if _, done, err := replay(ctx, tx, actor.IdempotencyKey, hash); err != nil || done {
		if err != nil {
			return ReplayResult{}, err
		}
		recorded, err := replayedForKey(ctx, tx, actor.IdempotencyKey)
		count, convErr := strconv.Atoi(recorded)
		if err != nil || convErr != nil {
			return ReplayResult{}, ErrUnavailable
		}
		return ReplayResult{Replayed: count}, commit(tx)
	}
	sub, err := subscriptionByID(ctx, tx, id)
	if err != nil {
		return ReplayResult{}, storeErr(err)
	}
	if sub.State != StateActive {
		return ReplayResult{}, ErrNotFound // a deleted subscription is never sent to again
	}
	n, err := queueReplays(ctx, tx, id, from, maxReplay)
	if err != nil {
		return ReplayResult{}, storeErr(err)
	}
	data := map[string]string{"event_types": strings.Join(sub.EventTypes, ","), "format": sub.Format,
		"endpoint_sha256": sha256Hex(sub.Endpoint), "request_sha256": hash, "replayed": strconv.Itoa(n)}
	if err = s.emit(ctx, tx, scope, actor, s.clock(), actionReplay, id, eventReplayed, data); err != nil {
		return ReplayResult{}, err
	}
	return ReplayResult{Replayed: n}, commit(tx)
}
