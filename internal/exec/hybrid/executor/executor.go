// Package executor is the data-plane side of hybrid work: it pulls leased items, journals each
// one and reports its result to control. The only kinds it executed (dep.eval.run and
// dep.eval.grade, graded through the sandbox) left with the data plane: it has no
// sandbox, reads no object store and runs nothing. Every item with a valid id is answered as an
// unknown capability always was: journal executing, persist the failed invalid_item result,
// report it. Control refuses every result (404, ErrTerminal), so the journal marks the item
// rejected; a 5xx or network error leaves it ready (resent on redelivery); a redelivery of a
// settled item is a duplicate.
package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

const MaxResultBytes = 256 << 10

// ErrUnaudited is an item a pre-split executor journaled unreportable (no sandbox audit digest).
var ErrUnaudited = errors.New("executor: no authenticated sandbox audit digest")
var ErrInvalid = errors.New("executor: invalid work")
var itemPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Result is the payload-free result body reported to control.
type Result struct {
	DataplaneID   string            `json:"dataplane_id"`
	ItemID        string            `json:"item_id"`
	Outcome       string            `json:"outcome"`
	FailureReason string            `json:"failure_reason,omitempty"`
	Scores        []json.RawMessage `json:"scores"`
}
type Reporter interface {
	Report(context.Context, string, []byte) error
}
type Config struct {
	TenantID, DataplaneID string
	Reporter              Reporter
	Journal               *Journal
	Now                   func() time.Time
}
type Executor struct {
	cfg Config
}

// New requires the tenant, the data plane, the reporter and the journal.
func New(c Config) (*Executor, error) {
	if !types.Valid(c.TenantID) || !hybridretention.ValidDataplaneID(c.DataplaneID) || c.Reporter == nil || c.Journal == nil {
		return nil, ErrInvalid
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Executor{cfg: c}, nil
}

// Execute persists the exact payload-free result before sending it.
func (x *Executor) Execute(ctx context.Context, w hybrid.WorkItem) error {
	if err := x.execute(ctx, w); !errors.Is(err, errDuplicate) {
		return err
	}
	return nil
}

// errDuplicate is an item the journal already settled (acknowledged or rejected) before this
// delivery; it is decided under the item lock, so concurrent deliveries are classified exactly.
var errDuplicate = errors.New("executor: duplicate delivery")

func (x *Executor) execute(ctx context.Context, w hybrid.WorkItem) error {
	// Serialize journal transitions for a delivered item. Worker concurrency uses one executor
	// per slot, sharing the journal's atomic per-item execution lock.
	unlock := x.cfg.Journal.lockItem(w.ID)
	defer unlock()
	if !itemPattern.MatchString(w.ID) {
		return ErrInvalid
	}
	prior, err := x.cfg.Journal.Get(w.ID)
	if err != nil {
		return err
	}
	switch prior.State {
	case "acknowledged", "rejected":
		return errDuplicate
	case "unreportable":
		return ErrUnaudited
	case "ready":
		return x.send(ctx, w.ID, prior.Body)
	}
	if err = x.cfg.Journal.Start(w.ID); err != nil {
		return err
	}
	// No capability is executable in this build: every item fails as invalid_item.
	return x.persistAndSend(ctx, w.ID, Result{DataplaneID: x.cfg.DataplaneID, ItemID: w.ID, Outcome: "failed",
		FailureReason: "invalid_item", Scores: []json.RawMessage{}})
}
func (x *Executor) persistAndSend(ctx context.Context, id string, out Result) error {
	b, e := json.Marshal(out)
	if e != nil || len(b) > MaxResultBytes {
		return ErrInvalid
	}
	if e = x.cfg.Journal.ready(id, b); e != nil {
		return e
	}
	return x.send(ctx, id, b)
}
func (x *Executor) send(ctx context.Context, id string, b []byte) error {
	e := x.cfg.Reporter.Report(ctx, id, b)
	if errors.Is(e, ErrTerminal) {
		return x.cfg.Journal.rejected(id)
	}
	if e != nil {
		return e
	}
	return x.cfg.Journal.acknowledged(id)
}

// exactKeys rejects duplicate keys at every level and trailing data (the journal file).
func exactKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var visit func() error
	visit = func() error {
		tok, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				tok, e = d.Token()
				key, ok := tok.(string)
				if e != nil || !ok || seen[key] {
					return ErrInvalid
				}
				seen[key] = true
				if e = visit(); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if e = visit(); e != nil {
					return e
				}
			}
		default:
			return ErrInvalid
		}
		_, e = d.Token()
		return e
	}
	if e := visit(); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return ErrInvalid
	}
	return nil
}

const (
	// DefaultConcurrency and MaxConcurrency bound HYBRID_EXECUTOR_CONCURRENCY.
	DefaultConcurrency = 4
	MaxConcurrency     = 32
)

// Metrics are the executor's series. No tenant, item or record label.
type Metrics struct {
	Items         *prometheus.CounterVec
	Inflight      prometheus.Gauge
	ReportRetries prometheus.Counter
}

// NewMetrics builds unregistered metrics.
func NewMetrics() *Metrics {
	return &Metrics{
		Items: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "hybrid_executor_items_total",
			Help: "Hybrid work items handled by the data-plane executor, by capability and outcome."}, []string{"capability", "outcome"}),
		Inflight: prometheus.NewGauge(prometheus.GaugeOpts{Name: "hybrid_executor_inflight",
			Help: "Hybrid work items the data-plane executor is executing now."}),
		ReportRetries: prometheus.NewCounter(prometheus.CounterOpts{Name: "hybrid_executor_report_retries_total",
			Help: "Result reports to control retried after a transient failure."}),
	}
}

// Collectors lists the series for registration.
func (m *Metrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.Items, m.Inflight, m.ReportRetries}
}

// Worker pulls leased items and executes at most Concurrency of them at a time. Pulling
// pauses while every slot is busy.
type Worker struct {
	Puller       hybrid.WorkPuller
	Executor     *Executor
	Concurrency  int
	PollInterval time.Duration
	Metrics      *Metrics
	// Log receives item IDs and bounded reasons only, never payload bytes.
	Log func(itemID, outcome string)
}

// ErrWorkerConfig is a worker missing a required part or with an out-of-range bound.
var ErrWorkerConfig = errors.New("executor: worker not configured")

// Run serves until ctx ends; it returns ctx's error.
func (w *Worker) Run(ctx context.Context) error {
	if w.Puller == nil || w.Executor == nil || w.Concurrency < 1 || w.Concurrency > MaxConcurrency || w.PollInterval <= 0 {
		return ErrWorkerConfig
	}
	slots := make(chan struct{}, w.Concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Wait for room before the next pull. Only this loop acquires slots, so
		// returning the probe leaves capacity available for the pulled batch.
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		<-slots
		items, err := w.Puller.Pull(ctx)
		if err != nil || len(items) == 0 {
			if err := sleepCtx(ctx, w.PollInterval); err != nil {
				return err
			}
			continue
		}
		for _, item := range items {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
			wg.Add(1)
			go func(item hybrid.WorkItem) {
				defer wg.Done()
				defer func() { <-slots }()
				w.handle(ctx, item)
			}(item)
		}
	}
}

func (w *Worker) handle(ctx context.Context, item hybrid.WorkItem) {
	if w.Metrics != nil {
		w.Metrics.Inflight.Inc()
		defer w.Metrics.Inflight.Dec()
	}
	outcome := w.Executor.Handle(ctx, item)
	if w.Metrics != nil {
		w.Metrics.Items.WithLabelValues(capabilityLabel(item.Capability), outcome).Inc()
	}
	if w.Log != nil && itemPattern.MatchString(item.ID) {
		w.Log(item.ID, outcome)
	}
}

// capabilityLabel bounds the capability label: no capability is executed in this build.
func capabilityLabel(string) string { return "other" }

// Handle executes one delivered item and returns a bounded outcome label: duplicate (already
// reported or rejected before this delivery), completed or failed (reported and acknowledged),
// rejected (control answered terminally, as it does for every result in this build),
// unreportable (an item a pre-split executor journaled without a sandbox audit digest),
// pending (result kept for re-send) or error.
func (x *Executor) Handle(ctx context.Context, item hybrid.WorkItem) string {
	err := x.execute(ctx, item)
	if errors.Is(err, errDuplicate) {
		return "duplicate"
	}
	if errors.Is(err, ErrUnaudited) {
		return "unreportable"
	}
	if !itemPattern.MatchString(item.ID) {
		return "error"
	}
	en, jerr := x.cfg.Journal.Get(item.ID)
	switch {
	case jerr != nil:
		return "error"
	case en.State == "rejected":
		return "rejected"
	case en.State == "ready":
		return "pending"
	case en.State != "acknowledged":
		return "error"
	}
	var body struct {
		Outcome string `json:"outcome"`
	}
	if json.Unmarshal(en.Body, &body) != nil || (body.Outcome != "completed" && body.Outcome != "failed") {
		return "error"
	}
	return body.Outcome
}
