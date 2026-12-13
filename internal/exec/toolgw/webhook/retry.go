package webhook

import (
	"context"
	"errors"
	"time"
)

// Retry policy.
//
// A callback is retried only when repeating it cannot execute the tool twice:
//
//   - failNotDelivered: the request was never fully written (dial / connect failure), so
//     the executor cannot have acted on it;
//   - failRefused: the executor answered 429 or 503, i.e. it explicitly refused the call
//     without performing it.
//
// Every other outcome is final: an ambiguous failure (timeout or connection loss after
// the request was written, 5xx other than 503, an unreadable response) may already have
// executed, and a permanent failure (other 4xx, 3xx, TLS/URL refusal) will not improve.
// Every attempt carries the same body and X-AGP-Idempotency-Key (and a fresh nonce), and
// the gateway's pre-execute reservation already guarantees the executor is invoked at
// most once per envelope idempotency key, so the budget is the only source of repeats
// and it is bounded by MaxAttempts and MaxElapsed.

// MaxAttempts is the largest configurable attempt count (first attempt included).
const MaxAttempts = 5

// Clock is injectable so backoff is deterministic under test (no real sleeps).
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RetryPolicy bounds retries: at most MaxAttempts attempts, exponential backoff from
// BaseBackoff capped at MaxBackoff, and no new attempt once MaxElapsed has passed since
// the first. Backoff has no jitter so it is reproducible; Retry-After (429/503) replaces
// the computed backoff when it is not above MaxBackoff, and ends the budget otherwise.
type RetryPolicy struct {
	MaxAttempts int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
	MaxElapsed  time.Duration
}

// Validate rejects a policy that is unbounded or cannot back off.
func (p RetryPolicy) Validate() error {
	switch {
	case p.MaxAttempts < 1 || p.MaxAttempts > MaxAttempts:
		return errors.New("webhook: retry max attempts must be in 1..5")
	case p.BaseBackoff <= 0 || p.MaxBackoff < p.BaseBackoff:
		return errors.New("webhook: retry backoff must be positive with max >= base")
	case p.MaxElapsed <= 0:
		return errors.New("webhook: retry budget must be positive")
	}
	return nil
}

type failureClass int

const (
	failPermanent    failureClass = iota // will not improve: never retried
	failAmbiguous                        // may have executed: never retried
	failNotDelivered                     // never reached the executor: retryable
	failRefused                          // executor refused without acting (429/503): retryable
)

// retryBudget tracks one call's attempts.
type retryBudget struct {
	policy   RetryPolicy
	start    time.Time
	attempts int // attempts already made
}

func newRetryBudget(p RetryPolicy, start time.Time) *retryBudget {
	return &retryBudget{policy: p, start: start, attempts: 1}
}

// next is called after a failed attempt. It reports whether another attempt is allowed
// and how long to wait first; when it allows one, the attempt is counted.
func (b *retryBudget) next(class failureClass, retryAfter time.Duration, now time.Time) (time.Duration, bool) {
	if class != failNotDelivered && class != failRefused {
		return 0, false
	}
	if b.attempts >= b.policy.MaxAttempts {
		return 0, false
	}
	wait := b.policy.BaseBackoff << (b.attempts - 1)
	if wait > b.policy.MaxBackoff || wait <= 0 {
		wait = b.policy.MaxBackoff
	}
	if retryAfter > 0 {
		if retryAfter > b.policy.MaxBackoff {
			return 0, false
		}
		wait = retryAfter
	}
	if now.Add(wait).Sub(b.start) >= b.policy.MaxElapsed {
		return 0, false
	}
	b.attempts++
	return wait, true
}
