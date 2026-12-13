package guardrail

import (
	"context"
	"errors"
	"regexp"
)

// Status is how one Run ended.
type Status string

const (
	StatusAnswered    Status = "answered"
	StatusNotEntitled Status = "not_entitled"
	StatusFailed      Status = "failed"
)

// Cause says why an outcome has an unscored segment. It is a closed set and never carries an error's text.
type Cause string

const (
	CauseDeadline  Cause = "deadline"  // the stage's deadline passed, or the caller's context ended
	CauseError     Cause = "error"     // Inspect returned an error other than ErrNotEntitled, or panicked
	CauseMalformed Cause = "malformed" // Run refused the result
	CauseUnusable  Cause = "unusable"  // the guardrail answered with no injection score for a segment
	CauseMixed     Cause = "mixed"     // set by a caller: a second classifier in one call
)

// Outcome is what Run made of one Inspect. Findings are the result's, one per segment, when answered.
type Outcome struct {
	Status     Status
	Cause      Cause
	Classifier Identity
	Findings   []Finding
}

const (
	maxDetectors  = 16
	maxLabels     = 16
	maxRedactions = 64
)

var detectorName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

var errPanicked = errors.New("guardrail: Inspect panicked")

type inspected struct {
	result Result
	err    error
}

// Run inspects segments of one kind under cfg's deadline. Inspect runs in its own goroutine, so a guardrail
// that ignores its context cannot hold the call past the deadline, and one that panics fails only this Run:
// the panic is recovered and its value is never read. The goroutine sends its one result on a channel of
// capacity 1, so it never blocks once Run has gone; Run never reads the result after the deadline.
func Run(ctx context.Context, g Guardrail, cfg StageConfig, kind Kind, segments []string) Outcome {
	if len(segments) == 0 {
		return Outcome{Status: StatusAnswered}
	}
	if g == nil {
		return Outcome{Status: StatusFailed, Cause: CauseError}
	}
	if ctx.Err() != nil {
		return Outcome{Status: StatusFailed, Cause: CauseDeadline}
	}
	ictx, cancel := context.WithTimeout(ctx, cfg.Normalize(0).Timeout)
	defer cancel()
	done := make(chan inspected, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- inspected{err: errPanicked}
			}
		}()
		result, err := g.Inspect(ictx, kind, segments)
		done <- inspected{result: result, err: err}
	}()
	var got inspected
	select {
	case got = <-done:
	case <-ictx.Done():
		return Outcome{Status: StatusFailed, Cause: CauseDeadline}
	}
	return finish(ictx, got, segments)
}

// finish makes the outcome of an Inspect that came back on the channel. ictx is the Inspect's context and is still
// live at this call (Run cancels it only after returning): an error that arrives when it has ended is the deadline,
// not an error of the guardrail, because Inspect and the deadline can both be ready when Run is woken late and the
// select then picks either. A panic is never a deadline, and a clean answer or a not-entitled
// answer that arrives with the context ended is kept as it is.
func finish(ictx context.Context, got inspected, segments []string) Outcome {
	if errors.Is(got.err, ErrNotEntitled) {
		return Outcome{Status: StatusNotEntitled}
	}
	if got.err != nil && !errors.Is(got.err, errPanicked) && ictx.Err() != nil {
		return Outcome{Status: StatusFailed, Cause: CauseDeadline}
	}
	if got.err != nil {
		return Outcome{Status: StatusFailed, Cause: CauseError}
	}
	if !accepted(got.result, segments) {
		return Outcome{Status: StatusFailed, Cause: CauseMalformed}
	}
	out := Outcome{Status: StatusAnswered, Classifier: got.result.Classifier, Findings: got.result.Findings}
	for i := range out.Findings {
		if out.Unscored(i) {
			out.Cause = CauseUnusable
		}
	}
	return out
}

// accepted is the result's contract: a valid classifier, one finding per segment, bounded scores, labels and
// redactions, and nothing on an unusable finding.
func accepted(r Result, segments []string) bool {
	if !r.Classifier.Valid() {
		return false
	}
	if len(r.Findings) != len(segments) {
		return false
	}
	for i, f := range r.Findings {
		if f.Unusable && (len(f.Scores) > 0 || len(f.Labels) > 0 || len(f.Redactions) > 0) {
			return false
		}
		if len(f.Scores) > maxDetectors || len(f.Labels) > maxLabels || len(f.Redactions) > maxRedactions {
			return false
		}
		for name, score := range f.Scores {
			if !detectorName.MatchString(name) || score < 0 || score > 100 {
				return false
			}
		}
		for _, label := range f.Labels {
			if !detectorName.MatchString(label) {
				return false
			}
		}
		for _, r := range f.Redactions {
			if r.Start < 0 || r.Start >= r.End || r.End > len(segments[i]) || !detectorName.MatchString(r.Label) {
				return false
			}
		}
	}
	return true
}

// Unscored reports that segment i has no usable answer: the run failed, its finding is unusable, or the
// guardrail answered with neither an injection nor a jailbreak score for it. A not-entitled outcome scores
// nothing and is never unscored.
func (o Outcome) Unscored(i int) bool {
	if o.Status == StatusNotEntitled {
		return false
	}
	if o.Status != StatusAnswered || i < 0 || i >= len(o.Findings) || o.Findings[i].Unusable {
		return true
	}
	_, scored := o.Score(i)
	return !scored
}

// Score is the highest of segment i's injection and jailbreak scores; false when it has neither. Other
// detectors never count.
func (o Outcome) Score(i int) (int, bool) {
	if o.Status != StatusAnswered || i < 0 || i >= len(o.Findings) || o.Findings[i].Unusable {
		return 0, false
	}
	best, found := 0, false
	for name, score := range o.Findings[i].Scores {
		if name != DetectorInjection && name != DetectorJailbreak {
			continue
		}
		if !found || score > best {
			best, found = score, true
		}
	}
	return best, found
}

// Closes reports that the stage denies the call: its fail mode is closed and some segment is unscored. A
// failed run has every segment unscored.
func (o Outcome) Closes(cfg StageConfig) bool {
	if cfg.Normalize(0).FailMode != FailClosed {
		return false
	}
	if o.Status == StatusFailed {
		return true
	}
	for i := range o.Findings {
		if o.Unscored(i) {
			return true
		}
	}
	return false
}
