package runtime

// Post-commit adoption. Manager.Start inserts its own AgentRun row, so it
// cannot drive a run another component already persisted. Adopt drives such a run, and Consumer
// hands runs from a component's run-start hook to Adopt after the creating transaction commits:
// the hook runs before commit, so a run is retried until Settle can see it and abandoned when it
// never becomes visible (a rolled-back start).: Adopt claims the run's supervision lease
// (lease.go) before the adapter starts it. A run queued or running when its process exits keeps its
// lease (or its adoption deadline) until it expires; then any replica's sweeper reclaims and ends it
// (reclaim.go). A run is never restarted on another replica.

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Consumer results reported to the observer (control_api_runtime_handoffs_total{result}).
const (
	ResultAdopted     = "adopted"
	ResultQueueFull   = "queue_full"
	ResultAbandoned   = "abandoned"
	ResultStartFailed = "start_failed"
	ResultEnded       = "ended"
	ResultRefused     = "refused"
)

// ConsumerResults is the closed observer result set.
var ConsumerResults = []string{ResultAdopted, ResultQueueFull, ResultAbandoned, ResultStartFailed, ResultEnded, ResultRefused}

// Adopt drives a running run that another component persisted: it re-authorizes the caller,
// waits for the run's creating transaction (ErrNotFound while it is uncommitted), never starts
// a run that already ended (ErrPrecondition), starts the adapter and supervises the run to its
// terminal state. An adapter Start error (or a RunBinder error) ends the run failed and is
// ErrUnavailable. A run of a killed agent ends cancelled and is ErrForbidden.
func (m *Manager) Adopt(ctx context.Context, run AgentRun) error {
	_, err := m.adopt(ctx, run)
	return err
}

// adopt reports invisible=true only when the run is not (yet) visible to Settle.
func (m *Manager) adopt(ctx context.Context, run AgentRun) (invisible bool, err error) {
	if err = m.authorize(ctx, run.TenantID); err != nil {
		return false, err
	}
	if !types.Valid(run.ID) || run.State != RunRunning {
		return false, ErrInvalid
	}
	current, err := m.store.Settle(ctx, run.ID)
	if err != nil {
		return errors.Is(err, ErrNotFound), err
	}
	if current.State != RunRunning {
		return false, ErrPrecondition
	}
	// the re-check before the adapter starts a run started elsewhere (the start checked in its own
	// transaction, before the hand-off queue): a killed agent's run ends cancelled and is never started.
	if err = m.killCheck(ctx, current.TenantID, current.AgentVersionID, current.Purpose); err != nil {
		state := RunFailed // no decision: fail closed, as a refused binding does
		if errors.Is(err, ErrForbidden) {
			state = RunCancelled // killed: the run ends as an operator's cancel would
		}
		_ = m.endWithRetry(ctx, current.ID, state)
		return false, err
	}
	if err = m.claim(ctx, current); err != nil {
		return false, err // claimed elsewhere or ended (ErrPrecondition), or no claim (ErrUnavailable)
	}
	actx, err := m.bind(ctx, current)
	if err != nil {
		m.release(current.ID)
		_ = m.endWithRetry(ctx, current.ID, RunFailed)
		return false, ErrUnavailable
	}
	if err = m.adapter.Start(actx, current); err != nil {
		m.release(current.ID)
		_ = m.endWithRetry(ctx, current.ID, RunFailed)
		return false, ErrUnavailable
	}
	m.supervise(ctx, current)
	return false, nil
}

const (
	defaultVisibilityWait = 5 * time.Second
	defaultVisibilityPoll = 50 * time.Millisecond
	maxConsumerCapacity   = 4096
	maxConsumerWorkers    = 32
)

// ConsumerOption configures a Consumer.
type ConsumerOption func(*Consumer)

// WithVisibility bounds how long (wait) and how often (poll) a worker retries a run its
// creating transaction has not committed yet. Non-positive values keep the defaults (5s, 50ms).
func WithVisibility(wait, poll time.Duration) ConsumerOption {
	return func(c *Consumer) {
		if wait > 0 {
			c.wait = wait
		}
		if poll > 0 {
			c.poll = poll
		}
	}
}

// WithObserver receives one result per handed-off run (ConsumerResults).
func WithObserver(observe func(result string)) ConsumerOption {
	return func(c *Consumer) { c.observe = observe }
}

type handoff struct {
	ctx context.Context
	run AgentRun
}

// Consumer is a bounded in-process queue of runs to adopt and the workers that adopt them.
type Consumer struct {
	m       *Manager
	queue   chan handoff
	workers int
	wait    time.Duration
	poll    time.Duration
	observe func(string)
	mu      sync.Mutex
	stopped bool
}

// NewConsumer builds a consumer over m with capacity 1..4096 queued runs and 1..32 workers.
func NewConsumer(m *Manager, capacity, workers int, opts ...ConsumerOption) (*Consumer, error) {
	if m == nil || capacity < 1 || capacity > maxConsumerCapacity || workers < 1 || workers > maxConsumerWorkers {
		return nil, ErrInvalid
	}
	c := &Consumer{m: m, queue: make(chan handoff, capacity), workers: workers, wait: defaultVisibilityWait, poll: defaultVisibilityPoll}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

func (c *Consumer) result(r string) {
	if c.observe != nil {
		c.observe(r)
	}
}

// Enqueue hands a run over without blocking. ctx must carry the verified tenant and Actor
// (and should not be cancelled with the request). A full queue or a stopped consumer is
// ErrUnavailable.
func (c *Consumer) Enqueue(ctx context.Context, run AgentRun) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return ErrUnavailable
	}
	select {
	case c.queue <- handoff{ctx: ctx, run: run}:
		return nil
	default:
		c.result(ResultQueueFull)
		return ErrUnavailable
	}
}

// Depth is the number of queued runs.
func (c *Consumer) Depth() int { return len(c.queue) }

// Run starts the workers and returns when ctx is done and every worker has exited. Runs still
// queued are left running. A stopped consumer refuses every later Enqueue.
func (c *Consumer) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < c.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.work(ctx)
		}()
	}
	<-ctx.Done()
	c.mu.Lock()
	c.stopped = true
	c.mu.Unlock()
	wg.Wait()
}

func (c *Consumer) work(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case h := <-c.queue:
			c.handle(ctx, h)
		}
	}
}

func (c *Consumer) handle(ctx context.Context, h handoff) {
	deadline := time.Now().Add(c.wait)
	for {
		invisible, err := c.m.adopt(h.ctx, h.run)
		switch {
		case err == nil:
			c.result(ResultAdopted)
			return
		case invisible:
			if !time.Now().Before(deadline) {
				c.result(ResultAbandoned)
				return
			}
			timer := time.NewTimer(c.poll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		case errors.Is(err, ErrPrecondition):
			c.result(ResultEnded)
			return
		case errors.Is(err, ErrUnavailable):
			c.result(ResultStartFailed)
			return
		default:
			// ErrUnauthenticated, ErrForbidden, ErrInvalid and an authorize-time ErrNotFound (pack
			// off, foreign tenant) are never retried.
			c.result(ResultRefused)
			return
		}
	}
}
