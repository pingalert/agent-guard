package modelgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// the chat surface's idempotent replay cache. A chat request that carries an Idempotency-Key is
// keyed on (tenant, agent, key) and bound to a digest of (run, model, canonical body). The first attempt
// claims the key (pending) before anything is spent; its answer replaces the claim (done) and is kept for
// ReplayTTL. A retry with the same key and digest is answered from the cache: the provider is not called,
// no budget is reserved, and its audit row says replayed with no cost. The same key with another digest is
// refused (ErrReplayMismatch), a key whose first attempt has not finished is refused (ErrReplayInProgress),
// and a failed attempt releases its claim so a retry can try again. A run classified pii or secret keeps
// no answer: its entry holds the digest and the usage only, and a retry is refused (ErrReplayNotReplayable).
// Every refusal of Complete (tenant, attribution, kill, run taint, visibility) is decided before the cache
// is read, so a replay is never a way past them. The key holds the agent the attribution resolved to:
// another agent of the tenant never receives this agent's answer.

var (
	// ErrReplayInProgress: an attempt with the same Idempotency-Key has not finished: 409, nothing spent.
	ErrReplayInProgress = errors.New("modelgw: idempotent request in progress")
	// ErrReplayMismatch: the Idempotency-Key was used for another request (body, model or run): 400.
	ErrReplayMismatch = errors.New("modelgw: idempotency key reused for another request")
	// ErrReplayNotReplayable: the first attempt with this Idempotency-Key completed in a run classified pii
	// or secret, whose answer is never kept: 409, nothing spent; the client retries with a new key.
	ErrReplayNotReplayable = errors.New("modelgw: idempotent answer not kept")
	// ErrReplayUnavailable: the replay store could not be read or written: 503, nothing spent.
	ErrReplayUnavailable = errors.New("modelgw: replay store unavailable")
)

const (
	// ReplayTTL is how long a completed chat answer is replayable.
	ReplayTTL = time.Hour
	// ReplayPendingTTL bounds a claim whose attempt never finishes (a crashed replica). It outlives the
	// longest attempt it covers (TestReplayClaimOutlivesTheAttempt): the claim and the completion on
	// Valkey, the reservation and the settlement on the ledger and the provider call, each bounded by its
	// own timeout.
	ReplayPendingTTL = 2 * time.Minute
	// ReplayStreamPendingTTL bounds the claim of a streamed attempt: it outlives the longest stream
	// (MaxStreamDuration) and the stages around it (TestReplayClaimOutlivesTheStream).
	ReplayStreamPendingTTL = 15 * time.Minute
	// replayMaxEntryBytes bounds a stored entry well under valkey.MaxBulkBytes (4 MiB): an entry the client
	// could never read back is not stored, and its claim is released.
	replayMaxEntryBytes = 2 << 20
	// resultReplayed is the result label and the audit reason of a replayed answer.
	resultReplayed = "replayed"
)

// Events of modelgw_replay_events_total: replay-store failures that change no answer, so that they are
// seen beyond a log line.
const (
	replayClaimUnavailable = "claim_unavailable"
	replayCompleteFailed   = "complete_failed"
	replayReleaseFailed    = "release_failed"
	replayEntryTooLarge    = "entry_too_large"
)

var replayEvents = []string{replayClaimUnavailable, replayCompleteFailed, replayReleaseFailed, replayEntryTooLarge}

// countReplay counts one replay-store event.
func (m *metrics) countReplay(event string) {
	if m == nil {
		return
	}
	m.replay.WithLabelValues(event).Inc()
}

// ReplayEntry is one cached attempt: pending (Done false) or its answer; Withheld marks an answer that is
// not kept (a pii or secret run: no model, message or finish reason). Stream marks a streamed attempt
//, whose answer is its delivered Chunks; Unmetered a stream whose provider reported no usage.
type ReplayEntry struct {
	Digest       string          `json:"digest"`
	Done         bool            `json:"done"`
	Withheld     bool            `json:"withheld,omitempty"`
	Stream       bool            `json:"stream,omitempty"`
	Model        string          `json:"model,omitempty"`
	Message      json.RawMessage `json:"message,omitempty"`
	FinishReason string          `json:"finish_reason,omitempty"`
	Chunks       []StreamChunk   `json:"chunks,omitempty"`
	Unmetered    bool            `json:"unmetered,omitempty"`
	Usage        Usage           `json:"usage"`
	CostMicros   int64           `json:"cost_micros"`
}

// ReplayStore keeps chat attempts by key (Options.Replay). Any store failure is an error other than
// ErrReplayInProgress, which Complete answers 503.
type ReplayStore interface {
	// Claim stores pending under key unless the key exists; it returns claimed true, or the existing entry.
	Claim(ctx context.Context, key string, pending ReplayEntry) (existing ReplayEntry, claimed bool, err error)
	// Complete replaces the claim under key with the done entry, kept for ReplayTTL.
	Complete(ctx context.Context, key string, done ReplayEntry) error
	// Release deletes the claim under key.
	Release(ctx context.Context, key string) error
}

// noReplay is the store of a gateway composed without one: a chat request that carries a replay key is
// refused 503, never served without the cache that keeps it from spending twice.
type noReplay struct{}

func (noReplay) Claim(context.Context, string, ReplayEntry) (ReplayEntry, bool, error) {
	return ReplayEntry{}, false, ErrReplayUnavailable // no store: every replay key is refused
}

func (noReplay) Complete(context.Context, string, ReplayEntry) error { return ErrReplayUnavailable }

func (noReplay) Release(context.Context, string) error { return nil }

func replayOrNone(store ReplayStore) ReplayStore {
	if store == nil {
		return noReplay{}
	}
	return store
}

// chatReplayKey is the cache key of an Idempotency-Key: the tenant, the resolved agent and a digest of the
// key (the raw key is never a store key).
func chatReplayKey(tenantID, agentID, idempotencyKey string) string {
	sum := sha256.Sum256([]byte("ent-harness/modelgw/replay-key/v1:" + idempotencyKey))
	return "modelgw:replay:" + tenantID + ":" + agentID + ":" + hex.EncodeToString(sum[:])
}

// chatReplayDigest binds a key to the resolved run, the model and the canonical body.
func chatReplayDigest(runID, model string, body []byte) string {
	h := sha256.New()
	h.Write([]byte("ent-harness/modelgw/replay-digest/v1:" + runID + ":" + model + ":"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// replayWithheld reports whether a run's answers are kept out of the cache: its decided classification
// holds the pii label or the secret level (lattice tokens, as flowReason reads them).
func replayWithheld(classification []string) bool {
	return classifiedPII(classification) || slices.Contains(classification, string(taint.Secret))
}

// replayStage claims key, or answers from the cache: hit true with the cached answer for a completed
// attempt with the same digest and the same form (streamed or not). Nothing is spent on any outcome.
func (g *Gateway) replayStage(ctx context.Context, key, digest string, stream bool) (ModelResponse, bool, error) {
	existing, claimed, err := g.replay.Claim(ctx, key, ReplayEntry{Digest: digest, Stream: stream})
	switch {
	case errors.Is(err, ErrReplayInProgress):
		return ModelResponse{}, false, ErrReplayInProgress
	case err != nil:
		g.metrics.countReplay(replayClaimUnavailable)
		g.logger.WarnContext(ctx, "modelgw.replay_unavailable")
		return ModelResponse{}, false, ErrReplayUnavailable
	case claimed:
		return ModelResponse{}, false, nil
	case existing.Digest != digest || existing.Stream != stream:
		return ModelResponse{}, false, ErrReplayMismatch
	case !existing.Done:
		return ModelResponse{}, false, ErrReplayInProgress
	case existing.Withheld:
		return ModelResponse{}, false, ErrReplayNotReplayable
	}
	return ModelResponse{Model: existing.Model, Message: existing.Message, FinishReason: existing.FinishReason, Chunks: existing.Chunks,
		Unmetered: existing.Unmetered, Usage: existing.Usage, CostMicros: existing.CostMicros, Replayed: true}, true, nil
}

// completeReplay caches a paid answer. With withhold (a pii or secret run) the entry keeps the digest and
// the usage but no message, so a retry is refused not replayable. An entry over replayMaxEntryBytes is not
// kept, nor a stream whose chunks were not kept (over the same bound): its claim is released and a retry is
// a new attempt. A failed write never changes the answer: the claim then expires with its pending lifetime,
// and a retry meanwhile is refused in progress.
func (g *Gateway) completeReplay(ctx context.Context, key, digest string, resp ModelResponse, withhold, stream bool) {
	done := ReplayEntry{Digest: digest, Done: true, Stream: stream, Model: resp.Model, Message: resp.Message, FinishReason: resp.FinishReason,
		Chunks: resp.Chunks, Unmetered: resp.Unmetered, Usage: resp.Usage, CostMicros: resp.CostMicros}
	if withhold {
		done = ReplayEntry{Digest: digest, Done: true, Stream: stream, Withheld: true, Usage: resp.Usage, CostMicros: resp.CostMicros}
	}
	if raw, err := json.Marshal(done); err != nil || len(raw) > replayMaxEntryBytes || (stream && !withhold && len(resp.Chunks) == 0) {
		g.metrics.countReplay(replayEntryTooLarge)
		g.logger.WarnContext(ctx, "modelgw.replay_entry_too_large", "model", resp.Model)
		g.releaseReplay(ctx, key)
		return
	}
	if err := g.replay.Complete(context.WithoutCancel(ctx), key, done); err != nil {
		g.metrics.countReplay(replayCompleteFailed)
		g.logger.ErrorContext(ctx, "modelgw.replay_store_failed", "model", resp.Model)
	}
}

// releaseReplay drops the claim of a failed attempt, so a retry is a new attempt.
func (g *Gateway) releaseReplay(ctx context.Context, key string) {
	if err := g.replay.Release(context.WithoutCancel(ctx), key); err != nil {
		g.metrics.countReplay(replayReleaseFailed)
		g.logger.WarnContext(ctx, "modelgw.replay_release_failed")
	}
}

// ValkeyReplay is the ReplayStore on the shared Valkey client: SET NX PX to claim, GET to read
// an existing entry, SET XX PX to complete, DEL to release. namespace prefixes every key (tests).
type ValkeyReplay struct {
	client    *valkey.Client
	namespace string
}

// NewValkeyReplay requires a client.
func NewValkeyReplay(client *valkey.Client, namespace string) (*ValkeyReplay, error) {
	if client == nil {
		return nil, errors.New("modelgw: valkey client required")
	}
	return &ValkeyReplay{client: client, namespace: namespace}, nil
}

func millis(d time.Duration) string { return strconv.FormatInt(d.Milliseconds(), 10) }

// Claim is SET NX PX; when the key exists it is read with GET. A key that expired between the two is in
// progress (the caller retries).
func (v *ValkeyReplay) Claim(ctx context.Context, key string, pending ReplayEntry) (ReplayEntry, bool, error) {
	raw, err := json.Marshal(pending)
	if err != nil {
		return ReplayEntry{}, false, ErrReplayUnavailable
	}
	ttl := ReplayPendingTTL
	if pending.Stream {
		ttl = ReplayStreamPendingTTL // a streamed attempt can run for MaxStreamDuration
	}
	reply, err := v.client.Do(ctx, "SET", v.namespace+key, string(raw), "NX", "PX", millis(ttl))
	if err != nil {
		return ReplayEntry{}, false, ErrReplayUnavailable
	}
	if reply.Kind == valkey.KindSimple && reply.Str == "OK" {
		return ReplayEntry{}, true, nil
	}
	if reply.Kind != valkey.KindBulk || !reply.Null {
		return ReplayEntry{}, false, ErrReplayUnavailable
	}
	got, err := v.client.Do(ctx, "GET", v.namespace+key)
	if err != nil || got.Kind != valkey.KindBulk {
		return ReplayEntry{}, false, ErrReplayUnavailable
	}
	if got.Null {
		return ReplayEntry{}, false, ErrReplayInProgress
	}
	var entry ReplayEntry
	if err := json.Unmarshal([]byte(got.Str), &entry); err != nil {
		return ReplayEntry{}, false, ErrReplayUnavailable
	}
	return entry, false, nil
}

// Complete is SET XX PX: it replaces an existing claim only.
func (v *ValkeyReplay) Complete(ctx context.Context, key string, done ReplayEntry) error {
	raw, err := json.Marshal(done)
	if err != nil {
		return ErrReplayUnavailable
	}
	reply, err := v.client.Do(ctx, "SET", v.namespace+key, string(raw), "XX", "PX", millis(ReplayTTL))
	if err != nil || reply.Kind != valkey.KindSimple || reply.Str != "OK" {
		return ErrReplayUnavailable
	}
	return nil
}

// Release is DEL.
func (v *ValkeyReplay) Release(ctx context.Context, key string) error {
	if _, err := v.client.Do(ctx, "DEL", v.namespace+key); err != nil {
		return ErrReplayUnavailable
	}
	return nil
}
