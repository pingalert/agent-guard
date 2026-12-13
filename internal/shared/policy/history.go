package policy

import (
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/secretscan"
)

// Trajectory history: the policy input's history is the last actions of the calling agent,
// read by the Tool Gateway from its own decision log (policy_decisions), oldest first. Nothing a
// caller sends can supply it: InputFromEnvelope never sets History, the envelope has no such
// field, the invoke body refuses unknown fields, and a label named "history" is
// input.labels.history, never input.history.
//
// The history is keyed by the agent's proven identity (the authenticated agent principal the
// gateway binds), across runs: the agent_run_id label is caller-asserted, so it is kept on each
// entry as a label (run_id) and never selects what the policy sees. Leaving the run label out
// or changing it does not reset the history.
//
// The shape is a contract (S3 builds on it): input.history is an array of
//
//	{"seq": <int>, "tool": <capability>, "outcome": <decision log outcome>,
//	 "taint_labels": [<taint label>...], "at": <RFC 3339 UTC time>, "run_id": <UUID>}
//
// seq is the action's position in the window (1 is its oldest action), tool the capability the
// call named (HistoryToolInvalid when it is not a capability name of at most MaxHistoryTool
// bytes), outcome the decision row's outcome (allowed, denied, failed, flagged or steered),
// taint_labels the envelope taint the gateway recorded on that row (at most
// MaxHistoryTaintLabels, see BoundHistoryEntry), at the row's time and run_id the run label the
// call carried (absent when it carried none).
//
// The window is the agent's last HistoryLimit actions within the last HistoryWindow (24 hours by
// default). Every decision row is an action, a denied attempt included: the window is filled by
// the agent's own calls, so a rule over it slows an exfiltration but cannot guarantee to stop
// it (an agent can age an action out of the window by making more calls, at the rate the
// gateway's limiter allows).
//
// input.history is present, possibly empty, for an agent whose identity the gateway proved; it
// is absent for a user or service caller and for an agent the gateway could not read a history
// for (no proven agent identity or no history source). A template that relies on the history
// treats an agent call without it as unknown (tool-history denies its egress).

const (
	// DefaultHistory is how many actions the gateway reads when it is not configured.
	DefaultHistory = 32
	// MaxHistory bounds history: a longer configuration is cut to it, and an input with more
	// entries is not a policy input (Decide answers deny invalid_input, the sandbox refuses it).
	MaxHistory = 128

	// DefaultHistoryWindow is how far back the gateway reads when it is not configured;
	// MinHistoryWindow and MaxHistoryWindow bound a configured window.
	DefaultHistoryWindow = 24 * time.Hour
	MinHistoryWindow     = time.Minute
	MaxHistoryWindow     = 31 * 24 * time.Hour

	// MaxHistoryTool bounds an entry's tool (the registry's bound on a capability name).
	MaxHistoryTool = 128
	// MaxHistoryTaintLabels bounds an entry's taint labels; each is a taint label (at most 32
	// bytes, within the gateway's 64-byte label bound).
	MaxHistoryTaintLabels = 16

	// HistoryToolInvalid is the tool of an entry whose recorded capability is not a capability
	// name within MaxHistoryTool (a no_capability attempt can record any string). It has no
	// dot, so it is never a registry capability.
	HistoryToolInvalid = "tool-invalid"
	// HistoryTaintInvalid is the only taint label of an entry whose recorded labels do not
	// parse (fail closed, like taint.LabeledPII).
	HistoryTaintInvalid = "taint-invalid"
	// HistoryTaintTruncated is the last taint label of an entry that recorded more than
	// MaxHistoryTaintLabels: the first MaxHistoryTaintLabels-1 labels, then this marker.
	HistoryTaintTruncated = "taint-truncated"
)

// HistoryEntry is one action of the agent in the policy input.
type HistoryEntry struct {
	Seq         int       `json:"seq"`
	Tool        string    `json:"tool"`
	Outcome     string    `json:"outcome"`
	TaintLabels []string  `json:"taint_labels"`
	At          time.Time `json:"at"`
	RunID       string    `json:"run_id,omitempty"`
}

// HistoryLimit is the number of actions to read for a configured limit n: DefaultHistory when n
// is not positive, at most MaxHistory.
func HistoryLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultHistory
	case n > MaxHistory:
		return MaxHistory
	}
	return n
}

// HistoryWindow is how far back to read for a configured window d: DefaultHistoryWindow when d
// is not positive, else d within MinHistoryWindow..MaxHistoryWindow.
func HistoryWindow(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return DefaultHistoryWindow
	case d < MinHistoryWindow:
		return MinHistoryWindow
	case d > MaxHistoryWindow:
		return MaxHistoryWindow
	}
	return d
}

var (
	historyTool  = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	historyTaint = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	historyRun   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// historyOutcomes is the decision log's outcome vocabulary.
	historyOutcomes = map[string]bool{"allowed": true, "denied": true, "failed": true, "flagged": true, "steered": true}
)

// BoundHistoryEntry returns e within the per-entry bound, so MaxHistory entries always fit the
// decision log's stored input (decisionlog.MaxInputBytes): a tool that is not a capability name
// of at most MaxHistoryTool bytes is HistoryToolInvalid; taint labels that do not all parse are
// [HistoryTaintInvalid], more than MaxHistoryTaintLabels are cut to the first
// MaxHistoryTaintLabels-1 and HistoryTaintTruncated; an unknown outcome is "denied" (the
// decision log knows no other, so it is never reached from it); a run_id that is not a UUID is
// absent; at is UTC. Seq is left as it is.
func BoundHistoryEntry(e HistoryEntry) HistoryEntry {
	if len(e.Tool) > MaxHistoryTool || !historyTool.MatchString(e.Tool) {
		e.Tool = HistoryToolInvalid
	}
	if !historyOutcomes[e.Outcome] {
		e.Outcome = "denied"
	}
	labels := make([]string, 0, min(len(e.TaintLabels), MaxHistoryTaintLabels))
	for _, label := range e.TaintLabels {
		if !historyTaint.MatchString(label) {
			labels = []string{HistoryTaintInvalid}
			break
		}
		if len(labels) == MaxHistoryTaintLabels-1 && len(e.TaintLabels) > MaxHistoryTaintLabels {
			labels = append(labels, HistoryTaintTruncated)
			break
		}
		labels = append(labels, label)
	}
	e.TaintLabels = labels
	if !historyRun.MatchString(e.RunID) {
		e.RunID = ""
	}
	e.At = e.At.UTC()
	return e
}

// historyScanner is the platform's credential rule set (secretscan, the gateway's output
// scanner): token prefixes and shapes, not words.
var historyScanner = secretscan.NewScanner()

// historyCredential reports whether a history tool or taint label looks like a credential (
// F1; labels: the label grammar admits a lowercase xoxb-... or sk-...). It uses the
// secret-scan patterns, not sensitiveInput: a capability named vault.read_secret is a tool, not a
// credential, and a history holding it must stay storable. The gateway already maps a tool it
// never resolved in the registry to HistoryToolInvalid; this keeps a credential-shaped string
// out of a stored input whatever its source.
func historyCredential(history []HistoryEntry) bool {
	for _, e := range history {
		if len(historyScanner.Scan(e.Tool)) > 0 {
			return true
		}
		for _, label := range e.TaintLabels {
			if len(historyScanner.Scan(label)) > 0 {
				return true
			}
		}
	}
	return false
}
