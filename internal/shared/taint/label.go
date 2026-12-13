// Package taint is the shared taint-label contract: the classification
// levels and taint labels a context-firewall retrieval carries, and Stamp, which writes
// them onto ActionEnvelopeV1 before any model or tool call.
//
// On the envelope, taint lives in labels["taint"] as a sorted, comma-joined set of labels
// and the classification levels live in classification[]. Both only ever grow: a stamp is
// a monotonic union and never clears what an earlier stamp wrote.
//
// Everything here fails closed: an unknown classification, a malformed label or an
// unparseable existing taint value is ErrInvalidTaint and is treated as labeled PII by
// LabeledPII. This package imports only the standard library, generated contracts and
// other internal/shared packages; it never imports internal/exec or internal/modules
// (tools/importcheck).
package taint

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// ErrInvalidTaint is returned for anything the taint contract cannot parse or classify.
var ErrInvalidTaint = errors.New("taint: invalid taint or classification")

// Classification is one canonical data classification level.
type Classification string

const (
	Public       Classification = "public"
	Internal     Classification = "internal"
	Confidential Classification = "confidential"
	Secret       Classification = "secret"
)

var ranks = map[Classification]int{Public: 0, Internal: 1, Confidential: 2, Secret: 3}

// ParseClassification accepts only the four canonical levels (case-insensitive, no
// surrounding space) and returns the lowercase canonical form.
func ParseClassification(raw string) (Classification, error) {
	c := Classification(strings.ToLower(raw))
	if _, ok := ranks[c]; !ok {
		return "", ErrInvalidTaint
	}
	return c, nil
}

// Rank orders levels public < internal < confidential < secret; unknown is above secret
// so that any comparison against a maximum fails closed.
func (c Classification) Rank() int {
	if r, ok := ranks[c]; ok {
		return r
	}
	return len(ranks)
}

// Label is one taint label: lowercase, starting with a letter, [a-z0-9-], at most 32
// characters, and never a credential-like word (the envelope rejects those in labels).
type Label string

// PII is the taint label that marks personal data.
const PII Label = "pii"

// Retrieved marks content that entered the envelope through context retrieval.
const Retrieved Label = "retrieved"

// LabelKey is the ActionEnvelopeV1.labels key that holds the taint set.
const LabelKey = "taint"

// maxLabelValue is the ActionEnvelopeV1 public label value bound.
const maxLabelValue = 256

var (
	labelShape = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// sensitiveWord mirrors the envelope's forbidden label words (internal/shared/contracts).
	sensitiveWord = regexp.MustCompile(`(?i)(secret|token|password|credential|authorization|api[_-]?key|private[_-]?key)`)
)

// ParseLabel lowercases raw and validates it.
func ParseLabel(raw string) (Label, error) {
	l := strings.ToLower(raw)
	if !labelShape.MatchString(l) || sensitiveWord.MatchString(l) {
		return "", ErrInvalidTaint
	}
	return Label(l), nil
}

// ParseLabels validates, lowercases, sorts and dedupes a label list.
func ParseLabels(raw []string) ([]Label, error) {
	out := make([]Label, 0, len(raw))
	for _, r := range raw {
		l, err := ParseLabel(r)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// IsPII is the labeled-PII rule: a classification of confidential or above, or the pii
// taint label.
func IsPII(classes []Classification, labels []Label) bool {
	for _, c := range classes {
		if c.Rank() >= Confidential.Rank() {
			return true
		}
	}
	return slices.Contains(labels, PII)
}
