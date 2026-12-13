// Package script is the deterministic scripted runtime adapter for tests
// (internal/adapters/runtime/script). Every run plays the same Script: Start
// emits run.started and plays steps until a run.awaiting_input step or the end;
// Resume continues after an awaiting step; a terminal step ends the run.
package script

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sync"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Name is the registry name; it equals this adapter's directory name.
const Name = "script"

// Step is one scripted event. Data is redacted metadata: string values only and
// no credential-shaped keys or values.
type Step struct {
	Type runtime.EventType `json:"type"`
	Data map[string]string `json:"data,omitempty"`
}

type Script struct {
	Steps []Step `json:"steps"`
}

var (
	safeDataKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	credential  = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
)

// Validate accepts only output, awaiting_input, succeeded and failed steps; a
// terminal step must be last. run.started, run.resumed and run.cancelled are
// emitted by the adapter itself and cannot be scripted.
func (s Script) Validate() error {
	if len(s.Steps) > 256 {
		return runtime.ErrInvalid
	}
	for i, step := range s.Steps {
		switch step.Type {
		case runtime.EventOutput, runtime.EventAwaitingInput:
		case runtime.EventSucceeded, runtime.EventFailed:
			if i != len(s.Steps)-1 {
				return runtime.ErrInvalid
			}
		default:
			return runtime.ErrInvalid
		}
		for key, value := range step.Data {
			if !safeDataKey.MatchString(key) || len(value) > 256 || credential.MatchString(key) || credential.MatchString(value) {
				return runtime.ErrInvalid
			}
		}
	}
	return nil
}

// ParseFixture strictly decodes the "script" member of a fixture document such as
// internal/exec/runtime/testdata/noop-start.json.
func ParseFixture(raw []byte) (Script, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Script{}, runtime.ErrInvalid
	}
	member, ok := doc["script"]
	if !ok {
		return Script{}, runtime.ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(member))
	dec.DisallowUnknownFields()
	var script Script
	if err := dec.Decode(&script); err != nil {
		return Script{}, runtime.ErrInvalid
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Script{}, runtime.ErrInvalid
	}
	if err := script.Validate(); err != nil {
		return Script{}, err
	}
	return script, nil
}

type Adapter struct {
	script Script
	log    *runtime.EventLog
	mu     sync.Mutex
	next   map[types.AgentRunID]int
}

var _ runtime.Adapter = (*Adapter)(nil)

func New(script Script) (*Adapter, error) {
	if err := script.Validate(); err != nil {
		return nil, err
	}
	return &Adapter{script: script, log: runtime.NewEventLog(), next: map[types.AgentRunID]int{}}, nil
}

// Factory returns a runtime.Factory for the given script.
func Factory(script Script) runtime.Factory {
	return func() (runtime.Adapter, error) { return New(script) }
}

// play appends steps from the run's cursor until an awaiting step or the end.
// The caller holds a.mu.
func (a *Adapter) play(id types.AgentRunID) error {
	for a.next[id] < len(a.script.Steps) {
		step := a.script.Steps[a.next[id]]
		a.next[id]++
		if _, err := a.log.Append(id, step.Type, step.Data); err != nil {
			return err
		}
		if step.Type == runtime.EventAwaitingInput {
			return nil
		}
	}
	return nil
}

func (a *Adapter) Start(_ context.Context, run runtime.AgentRun) error {
	if !types.Valid(run.ID) {
		return runtime.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.log.Known(run.ID) {
		return nil
	}
	if err := a.log.Open(run.ID); err != nil {
		return err
	}
	if _, err := a.log.Append(run.ID, runtime.EventStarted, nil); err != nil {
		return err
	}
	a.next[run.ID] = 0
	return a.play(run.ID)
}

// Resume continues a run that is waiting for input; input values are not echoed.
func (a *Adapter) Resume(_ context.Context, run runtime.AgentRun, _ map[string]string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.log.Last(run.ID)
	if !ok || last.Type != runtime.EventAwaitingInput {
		return runtime.ErrPrecondition
	}
	if _, err := a.log.Append(run.ID, runtime.EventResumed, nil); err != nil {
		return err
	}
	return a.play(run.ID)
}

// Cancel is idempotent: unknown or already-ended runs are a no-op.
func (a *Adapter) Cancel(_ context.Context, run runtime.AgentRun) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	last, ok := a.log.Last(run.ID)
	if !ok || last.Terminal() {
		return nil
	}
	_, err := a.log.Append(run.ID, runtime.EventCancelled, nil)
	return err
}

func (a *Adapter) Events(ctx context.Context, runID types.AgentRunID) (<-chan runtime.RuntimeEvent, error) {
	return a.log.Subscribe(ctx, runID)
}
