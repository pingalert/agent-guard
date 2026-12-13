package mcpdef

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// Injection scoring of a pinned definition. A tool's definition is text an upstream server wrote and the
// agent reads as if it were the platform's (the description, the titles and descriptions inside the schemas, the
// property names, enum values and defaults), so it is scored like untrusted tool output: every string of
// the canonical definition, keys and values, one per line, read by injection.Detect with untrusted set.

// InjectionThreshold is the score (0..100) from which a definition is flagged: the detector's default threshold, as
// for tool output (toolgw.OutputInjectionThreshold).
const InjectionThreshold = 70

// Injection is a definition's injection score: Score in 0..100, the detector's signals (strongest first, never nil)
// and Flagged when the score reaches InjectionThreshold or the text is longer than the detector reads
// (injection.MaxBytes), so text past the cut cannot hide an injection.
type Injection struct {
	Score   int
	Signals []string
	Flagged bool
}

// ScoreInjection scores a definition's canonical JSON (Definition.Canonical).
func ScoreInjection(canonical json.RawMessage) Injection {
	found := injection.Detect(definitionText(canonical), true)
	score := int(math.Round(found.Score * 100))
	return Injection{Score: score, Signals: found.Signals, Flagged: score >= InjectionThreshold || found.Truncated}
}

// definitionText is every string of a definition, keys and values, decoded and one per line, read until the text
// passes injection.MaxBytes (Detect then reports it truncated). Numbers, true, false and null carry no phrase.
func definitionText(canonical json.RawMessage) string {
	var b strings.Builder
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	for b.Len() <= injection.MaxBytes {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if text, ok := tok.(string); ok {
			b.WriteString(text)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// Text is a definition's text as the injection detector reads it (every string, keys and values, one per line),
// cut to injection.MaxBytes on a rune boundary: what a model classifier is asked to score.
func Text(canonical json.RawMessage) string {
	return injection.Bound(definitionText(canonical))
}

// ScoreStored scores a pinned definition read back from storage (pins made before their score was kept).
// Governance 0047 stores it as jsonb, whose key order and spacing are not the canonical ones, so its keys are sorted
// again first and it scores as ScoreInjection scored the canonical definition; a document that does not decode is
// scored as it is.
func ScoreStored(stored json.RawMessage) Injection {
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) == nil {
		if canonical, err := encode(value); err == nil {
			stored = canonical
		}
	}
	return ScoreInjection(stored)
}
