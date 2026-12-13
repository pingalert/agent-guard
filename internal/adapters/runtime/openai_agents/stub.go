// Package openaiagents is the reference OpenAI Agents runtime adapter stub
// (internal/adapters/runtime/openai_agents). It shows how a vendor adapter maps a
// vendor stream onto runtime events, and replays a recorded OpenAI Agents SDK
// stream instead of calling the vendor.
//
// It never calls a paid API: this file imports no network, TLS, process or vendor
// SDK package (enforced by TestOpenAIAgentsStubOpensNoSocket), and live mode is
// rejected. A live adapter, its SDK and Envoy egress are out of scope for
// and need their own reference.
package openaiagents

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Name is the registry name; it equals this adapter's directory name.
const Name = "openai_agents"

const (
	// ModeRecorded replays the recorded stream; it is the default and the only mode.
	ModeRecorded = "recorded"
	// ModeLive would call the vendor; it is rejected.
	ModeLive = "live"
)

// ErrLiveUnsupported rejects live vendor calls (FAILED_PRECONDITION).
var ErrLiveUnsupported = fmt.Errorf("openai_agents live mode is not implemented: %w", runtime.ErrPrecondition)

type Config struct {
	// Mode is ModeRecorded (default when empty) or ModeLive (rejected).
	Mode string
}

// recordedStream is a recorded OpenAI Agents SDK Runner.run_streamed() event
// sequence (one JSON object per line). The text delta is recorded only to prove
// the mapping drops model output.
const recordedStream = `{"type":"agent_updated_stream_event","new_agent":{"name":"reference-agent"}}
{"type":"raw_response_event","data":{"type":"response.output_text.delta","delta":"Hello"}}
{"type":"run_item_stream_event","name":"message_output_created","item":{"type":"message_output_item"}}
{"type":"run_complete"}`

type vendorEvent struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Data struct {
		Type string `json:"type"`
	} `json:"data"`
	Item struct {
		Type string `json:"type"`
	} `json:"item"`
}

// mapEvent maps one vendor event to a runtime event type and redacted metadata:
// only vendor event names are kept, never text, arguments or agent instructions.
func mapEvent(event vendorEvent) (runtime.EventType, map[string]string, error) {
	switch event.Type {
	case "agent_updated_stream_event":
		return runtime.EventOutput, map[string]string{"vendor_event": event.Type}, nil
	case "raw_response_event":
		return runtime.EventOutput, map[string]string{"vendor_event": event.Type, "vendor_data_type": event.Data.Type}, nil
	case "run_item_stream_event":
		return runtime.EventOutput, map[string]string{"vendor_event": event.Type, "vendor_item": event.Name, "vendor_item_type": event.Item.Type}, nil
	case "run_complete":
		return runtime.EventSucceeded, map[string]string{"mode": ModeRecorded}, nil
	case "run_error":
		return runtime.EventFailed, map[string]string{"mode": ModeRecorded}, nil
	}
	return "", nil, runtime.ErrInvalid
}

type Adapter struct {
	mu  sync.Mutex
	log *runtime.EventLog
}

var _ runtime.Adapter = (*Adapter)(nil)

func New(cfg Config) (*Adapter, error) {
	switch cfg.Mode {
	case "", ModeRecorded:
		return &Adapter{log: runtime.NewEventLog()}, nil
	case ModeLive:
		return nil, ErrLiveUnsupported
	}
	return nil, runtime.ErrInvalid
}

// Factory returns a runtime.Factory for cfg.
func Factory(cfg Config) runtime.Factory {
	return func() (runtime.Adapter, error) { return New(cfg) }
}

// Start replays the recorded stream synchronously; a retried start adds nothing.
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
	if _, err := a.log.Append(run.ID, runtime.EventStarted, map[string]string{"mode": ModeRecorded}); err != nil {
		return err
	}
	lines := bufio.NewScanner(strings.NewReader(recordedStream))
	for lines.Scan() {
		var event vendorEvent
		if err := json.Unmarshal(lines.Bytes(), &event); err != nil {
			return runtime.ErrInvalid
		}
		typ, data, err := mapEvent(event)
		if err != nil {
			return err
		}
		if _, err = a.log.Append(run.ID, typ, data); err != nil {
			return err
		}
	}
	return lines.Err()
}

// Resume is unsupported: the recorded run never waits for input.
func (a *Adapter) Resume(context.Context, runtime.AgentRun, map[string]string) error {
	return runtime.ErrPrecondition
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
	if errors.Is(err, runtime.ErrPrecondition) {
		return nil
	}
	return err
}

func (a *Adapter) Events(ctx context.Context, runID types.AgentRunID) (<-chan runtime.RuntimeEvent, error) {
	return a.log.Subscribe(ctx, runID)
}
