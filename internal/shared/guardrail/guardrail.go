// Package guardrail is the interface of a text guardrail: a classifier that inspects segments of
// one kind of text and scores each per detector, with its own identity, and the fail mode and deadline a caller runs
// it under (run.go). Standard library only; it imports no internal package.
//
// The Tool Gateway's model path (internal/exec/toolgw ClassifierClient, control-api's classify route) is the first
// implementation; vendor adapters plug into the same interface.
package guardrail

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Kind is the kind of text inspected: the stage of "per tenant and stage".
type Kind string

const (
	KindPrompt     Kind = "prompt"
	KindToolArgs   Kind = "tool_args"
	KindToolOutput Kind = "tool_output"
	KindRetrieval  Kind = "retrieval"
)

// ParseKind is the kind named exactly s.
func ParseKind(s string) (Kind, bool) {
	switch kind := Kind(s); kind {
	case KindPrompt, KindToolArgs, KindToolOutput, KindRetrieval:
		return kind, true
	}
	return "", false
}

// DetectorInjection and DetectorJailbreak are the two detectors whose score is an injection score. Other detectors
// never move it.
const (
	DetectorInjection = "injection"
	DetectorJailbreak = "jailbreak"
)

// Identity names a classifier and its version: String is "<id>@<version>", the decision row's classifier.
type Identity struct{ ID, Version string }

var (
	identityID      = regexp.MustCompile(`^[a-z][a-z0-9._:-]{0,95}$`)
	identityVersion = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// String is ID + "@" + Version.
func (id Identity) String() string { return id.ID + "@" + id.Version }

// Valid reports that the id and the version are in their grammars (shared 0027's CHECK is the same).
func (id Identity) Valid() bool {
	return identityID.MatchString(id.ID) && identityVersion.MatchString(id.Version)
}

// ParseIdentity splits s at its one "@" and requires a valid identity.
func ParseIdentity(s string) (Identity, bool) {
	if strings.Count(s, "@") != 1 {
		return Identity{}, false
	}
	id, version, _ := strings.Cut(s, "@")
	identity := Identity{ID: id, Version: version}
	if !identity.Valid() {
		return Identity{}, false
	}
	return identity, true
}

// Redaction is a span of a segment the guardrail labels (byte offsets into the segment).
type Redaction struct {
	Start, End int
	Label      string
}

// Finding is the guardrail's answer for one segment: scores per detector (0..100), labels and redactions, or
// Unusable when it gave no usable answer for that segment.
type Finding struct {
	Scores     map[string]int
	Labels     []string
	Redactions []Redaction
	Unusable   bool
}

// Result is one Inspect's answer: the classifier that gave it and one finding per segment, in order.
type Result struct {
	Classifier Identity
	Findings   []Finding
}

// Guardrail inspects segments of one kind. An error wrapping ErrNotEntitled says the tenant does not have this
// guardrail; any other error fails the whole inspection.
type Guardrail interface {
	Inspect(ctx context.Context, kind Kind, segments []string) (Result, error)
}

// ErrNotEntitled: the tenant is not entitled to this guardrail. It is not a failure: nothing is scored and nothing
// fails closed for it.
var ErrNotEntitled = errors.New("guardrail: the tenant is not entitled to this guardrail")

// FailMode is what a stage does with a segment the guardrail could not score: closed denies the call, open keeps the
// heuristic and says so.
type FailMode string

const (
	FailClosed FailMode = "closed"
	FailOpen   FailMode = "open"
)

// ParseFailMode is the fail mode named exactly s (lowercase).
func ParseFailMode(s string) (FailMode, bool) {
	switch mode := FailMode(s); mode {
	case FailClosed, FailOpen:
		return mode, true
	}
	return "", false
}

// DefaultTimeout and MaxTimeout bound one stage's inspection.
const (
	DefaultTimeout = 10 * time.Second
	MaxTimeout     = 30 * time.Second
)

// StageConfig is one tenant's and kind's deadline and fail mode.
type StageConfig struct {
	Timeout  time.Duration
	FailMode FailMode
}

// Normalize fails closed and bounded: a fail mode other than closed or open is closed; a timeout at or below 0 is def
// (itself DefaultTimeout when at or below 0); a timeout above MaxTimeout is MaxTimeout.
func (c StageConfig) Normalize(def time.Duration) StageConfig {
	if c.FailMode != FailClosed && c.FailMode != FailOpen {
		c.FailMode = FailClosed
	}
	if def <= 0 {
		def = DefaultTimeout
	}
	if c.Timeout <= 0 {
		c.Timeout = def
	}
	if c.Timeout > MaxTimeout {
		c.Timeout = MaxTimeout
	}
	return c
}
