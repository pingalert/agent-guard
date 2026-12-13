package hybrid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Heartbeat is what the data plane pushes to control to prove liveness and carry the two
// digests control needs to reconcile bundle rotation and kill state: BundleDigest (the
// signed workload bundle currently running) and KillSnapshotDigest (the kill-switch
// snapshot this data plane last applied). Tenant and data-plane identity are never carried
// as a header or a body field here: control derives them from the mTLS client certificate
// the request arrived on (see docs/operator/hybrid.md, api/openapi/fragments/p5-hybrid.yaml).
type Heartbeat struct {
	DataplaneID        string    `json:"dataplane_id"`
	SentAt             time.Time `json:"sent_at"`
	BundleDigest       string    `json:"bundle_digest"`
	KillSnapshotDigest string    `json:"kill_snapshot_digest"`
}

// ErrHeartbeatInvalid is a presence-checked validation failure: a missing field is
// rejected, never silently zero-valued.
var ErrHeartbeatInvalid = errors.New("hybrid: invalid heartbeat")

// Valid reports whether every field of h is present.
func (h Heartbeat) Valid() error {
	switch {
	case h.DataplaneID == "":
		return fmt.Errorf("%w: dataplane_id", ErrHeartbeatInvalid)
	case h.SentAt.IsZero():
		return fmt.Errorf("%w: sent_at", ErrHeartbeatInvalid)
	case h.BundleDigest == "":
		return fmt.Errorf("%w: bundle_digest", ErrHeartbeatInvalid)
	case h.KillSnapshotDigest == "":
		return fmt.Errorf("%w: kill_snapshot_digest", ErrHeartbeatInvalid)
	}
	return nil
}

// idempotencyKey is deterministic for one logical heartbeat (same dataplane, same instant),
// so every retry of one Push call, and a true replay of that key (control's responsibility),
// reuses it rather than minting a new one per attempt.
func (h Heartbeat) idempotencyKey() string {
	return h.DataplaneID + ":" + h.SentAt.UTC().Format(time.RFC3339Nano)
}

// ErrHeartbeatNotConfigured reports a pusher missing a required field.
var ErrHeartbeatNotConfigured = errors.New("hybrid: heartbeat pusher not configured")

// ErrHeartbeatTooSoon is returned when Push is called before MinInterval has elapsed since
// the last successfully pushed heartbeat (bounded push rate).
var ErrHeartbeatTooSoon = errors.New("hybrid: heartbeat pushed too soon")

// ErrHeartbeatFailed wraps a push that exhausted its bounded retries.
var ErrHeartbeatFailed = errors.New("hybrid: heartbeat push failed")

// HeartbeatPusher pushes one heartbeat to control.
type HeartbeatPusher interface {
	Push(ctx context.Context, hb Heartbeat) error
}

// HTTPHeartbeatPusher pushes heartbeats over Client (built by NewMTLSClient in production;
// requireMTLSClient re-validates it on every call) to control's public HTTP heartbeat
// endpoint. Both the retry count and the push rate are bounded: MaxRetries caps one push's
// attempts and MinInterval refuses a push that arrives before the previous successful one
// could plausibly be stale.
type HTTPHeartbeatPusher struct {
	Client       *http.Client
	Endpoint     string
	MaxRetries   int
	RetryBackoff time.Duration
	MinInterval  time.Duration

	mu       sync.Mutex
	lastSent time.Time
}

// Push validates hb, enforces the bounded push rate, then sends it with bounded retries.
func (p *HTTPHeartbeatPusher) Push(ctx context.Context, hb Heartbeat) error {
	if p.Client == nil || p.Endpoint == "" {
		return ErrHeartbeatNotConfigured
	}
	if err := requireMTLSClient(p.Client, p.Endpoint); err != nil {
		return err
	}
	if err := hb.Valid(); err != nil {
		return err
	}
	p.mu.Lock()
	if !p.lastSent.IsZero() && p.MinInterval > 0 && hb.SentAt.Before(p.lastSent.Add(p.MinInterval)) {
		p.mu.Unlock()
		return ErrHeartbeatTooSoon
	}
	p.mu.Unlock()

	body, err := json.Marshal(hb)
	if err != nil {
		return err
	}
	idempotencyKey := hb.idempotencyKey()
	retries := p.MaxRetries
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			if err = sleepOrDone(ctx, p.RetryBackoff); err != nil {
				return err
			}
		}
		pushErr := p.doPush(ctx, body, idempotencyKey)
		if pushErr == nil {
			p.mu.Lock()
			p.lastSent = hb.SentAt
			p.mu.Unlock()
			return nil
		}
		lastErr = pushErr
		if !errors.Is(pushErr, errRetryable) {
			return pushErr
		}
	}
	return fmt.Errorf("%w: %v", ErrHeartbeatFailed, lastErr)
}

func (p *HTTPHeartbeatPusher) doPush(ctx context.Context, body []byte, idempotencyKey string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", idempotencyKey)
	resp, err := p.Client.Do(req)
	if err != nil {
		return classifyTransportError(err)
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusAccepted:
		return nil
	case resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests:
		return fmt.Errorf("%w: status %d", errRetryable, resp.StatusCode)
	default:
		return fmt.Errorf("hybrid: heartbeat push: status %d", resp.StatusCode)
	}
}
