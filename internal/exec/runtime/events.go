package runtime

// Durable run events (governance migration 0031). The Manager records every event its
// adapter emits for a run it supervises in a RunEventStore (agent_run_events), in the run's
// tenant, before it persists the run's terminal state. The run timeline, and Manager.Events after
// a restart or on another replica, read them back. The adapters' EventLog is only their
// in-process delivery buffer.

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Record results reported to the event observer (control_api_runtime_events_total{result}).
const (
	RecordOK       = "recorded"
	RecordReplayed = "replayed"
	RecordWithheld = "withheld"
	RecordConflict = "conflict"
	RecordFailed   = "failed"
)

// RecordResults is the closed observer result set.
var RecordResults = []string{RecordOK, RecordReplayed, RecordWithheld, RecordConflict, RecordFailed}

const (
	// MaxReplayEvents bounds one replay of a run's recorded events.
	MaxReplayEvents = 10000
	// MaxRunEventSeq is the highest seq the store accepts (agent_run_events_seq). It equals the replay
	// cap, so a replay is always the run's whole record.
	MaxRunEventSeq      = MaxReplayEvents
	maxEventDataEntries = 32
	maxEventDataValue   = 256
)

// eventAppendTimeout bounds one Append attempt: the supervising context has no deadline.
var eventAppendTimeout = 2 * time.Second

var (
	eventDataKey = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	longHex      = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
)

// controlRune reports a control character (below U+0020, or U+007F).
func controlRune(r rune) bool { return r < 0x20 || r == 0x7f }

// RunEventStore is the durable, append-only record of runtime events. Every call is bound to the
// tenant of ctx (RLS); a run the tenant cannot see is ErrNotFound.
type RunEventStore interface {
	// Append records one event and returns RecordOK, RecordWithheld (recorded without its data) or
	// RecordReplayed (the same content was already recorded under this seq; nothing written). Other
	// content under a recorded seq is ErrConflict.
	Append(ctx context.Context, event RuntimeEvent) (string, error)
	// List returns at most limit recorded events of the run in seq order.
	List(ctx context.Context, id types.AgentRunID, limit int) ([]RuntimeEvent, error)
}

// WithEventStore records every event of the runs the Manager supervises in store, and replays them
// from it when the adapter no longer knows a run. Without it nothing is recorded.
func WithEventStore(store RunEventStore) Option {
	return func(m *Manager) { m.events = store }
}

// WithEventObserver receives one RecordResults value per supervised event.
func WithEventObserver(observe func(result string)) Option {
	return func(m *Manager) { m.observeEvent = observe }
}

// recordableData returns the data to store and whether the event's data may be stored at all. Data
// that breaks the redaction rule is withheld: more than 32 entries; a key outside eventDataKey; a
// value over 256 bytes, not valid UTF-8 or with a control character; a credential-shaped key or
// value; a value the platform payload rule (audit.ScanSecrets) refuses; a URL, an email or a run of
// 32 or more hex digits. Empty data is nil.
func recordableData(data map[string]string) (map[string]string, bool) {
	if len(data) > maxEventDataEntries {
		return nil, false
	}
	for key, value := range data {
		if !eventDataKey.MatchString(key) {
			return nil, false
		}
		if len(value) > maxEventDataValue {
			return nil, false
		}
		if !utf8.ValidString(value) {
			return nil, false
		}
		if strings.ContainsFunc(value, controlRune) {
			return nil, false
		}
		if keyLeak.MatchString(key + "=" + value) {
			return nil, false
		}
		if audit.ScanSecrets(value) != nil {
			return nil, false
		}
		if strings.Contains(value, "://") {
			return nil, false
		}
		if strings.Contains(value, "@") {
			return nil, false
		}
		if longHex.MatchString(value) {
			return nil, false
		}
	}
	if len(data) == 0 {
		return nil, true
	}
	copied := make(map[string]string, len(data))
	for key, value := range data {
		copied[key] = value
	}
	return copied, true
}

// record appends one supervised event with the bounded retry of endWithRetry (only ErrUnavailable,
// a timed-out attempt included, is retried) and reports one result; a failure never stops
// supervision. Each attempt has its own timeout: a timed-out insert that did commit is replayed.
func (m *Manager) record(ctx context.Context, event RuntimeEvent) {
	if m.events == nil {
		return
	}
	result := RecordFailed
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		}
		actx, cancel := context.WithTimeout(ctx, eventAppendTimeout)
		got, err := m.events.Append(actx, event)
		cancel()
		if err == nil {
			result = got
			break
		}
		if errors.Is(err, ErrConflict) {
			result = RecordConflict
			break
		}
		if !errors.Is(err, ErrUnavailable) {
			break
		}
	}
	if m.observeEvent != nil {
		m.observeEvent(result)
	}
}

// replay serves a run its adapter does not know (the process restarted, or another replica
// supervises it) from the record: the events in seq order, then the channel closes. A Manager
// without an event store, or a run with no recorded event, is ErrNotFound.
func (m *Manager) replay(ctx context.Context, id types.AgentRunID) (<-chan RuntimeEvent, error) {
	if m.events == nil {
		return nil, ErrNotFound
	}
	recorded, err := m.events.List(ctx, id, MaxReplayEvents)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, ErrUnavailable
	}
	if len(recorded) == 0 {
		return nil, ErrNotFound
	}
	out := make(chan RuntimeEvent, len(recorded))
	for _, event := range recorded {
		out <- event
	}
	close(out)
	return out, nil
}
