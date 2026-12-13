package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
)

const (
	// ResultPath is NT7's data-plane result route.
	ResultPath = "/v1/hybrid/work-results"
	// MaxReportAttempts bounds one report: the first attempt and at most 5 retries.
	MaxReportAttempts = 6
)

var (
	// ErrTerminal is a result control will never accept for this item (404, 409, 412, other 4xx).
	ErrTerminal = errors.New("executor: result rejected by control")
	// ErrReportFailed is a report that exhausted its bounded retries; the journal keeps the
	// exact body and the next delivery of the item re-sends it.
	ErrReportFailed = errors.New("executor: result report failed")
)

// HTTPReporter posts results to control's result route over the hybrid mTLS-only client
// (hybrid.NewMTLSClient; hybrid.RequireMTLSClient re-checks it on every call): https only,
// pinned CA, TLS 1.3, no redirects. Idempotency-Key is the item ID.
type HTTPReporter struct {
	Client   *http.Client
	Endpoint string // control origin, https://host[:port]
	Backoff  time.Duration
	// Retried and Terminal count retries and terminal answers (no labels).
	Retried  func()
	Terminal func(status int)

	sleep func(context.Context, time.Duration) error
}

// Report sends body once per attempt until 200, a terminal status, or the bound.
func (r *HTTPReporter) Report(ctx context.Context, itemID string, body []byte) error {
	endpoint := strings.TrimSuffix(r.Endpoint, "/") + ResultPath
	if err := hybrid.RequireMTLSClient(r.Client, endpoint); err != nil {
		return err
	}
	if !itemPattern.MatchString(itemID) || len(body) == 0 || len(body) > MaxResultBytes {
		return ErrInvalid
	}
	sleep := r.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	var last error
	for attempt := 0; attempt < MaxReportAttempts; attempt++ {
		if attempt > 0 {
			if r.Retried != nil {
				r.Retried()
			}
			// Exponential backoff with full jitter: [d/2, d) for d = Backoff * 2^(attempt-1).
			d := r.Backoff << (attempt - 1)
			if d > 0 {
				d = d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) // #nosec G404 -- retry jitter, not a secret
			}
			if err := sleep(ctx, d); err != nil {
				return err
			}
		}
		status, err := r.once(ctx, endpoint, itemID, body)
		switch {
		case err != nil:
			if errors.Is(err, hybrid.ErrMTLSRequired) {
				return err
			}
			last = err
		case status == http.StatusOK:
			return nil
		case status >= 500 || status == http.StatusTooManyRequests || status == http.StatusRequestTimeout:
			last = fmt.Errorf("status %d", status)
		default:
			if r.Terminal != nil {
				r.Terminal(status)
			}
			return fmt.Errorf("%w: status %d", ErrTerminal, status)
		}
	}
	return fmt.Errorf("%w: %v", ErrReportFailed, last)
}

func (r *HTTPReporter) once(ctx context.Context, endpoint, itemID string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", itemID)
	resp, err := r.Client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
