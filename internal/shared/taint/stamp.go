package taint

import (
	"slices"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// Stamp writes taint labels and classification levels onto the envelope: labels["taint"]
// becomes the sorted union of the existing and new labels and every new level is appended
// to classification[] if absent. Stamp never removes anything. It validates everything
// before writing, so an error (ErrInvalidTaint) leaves the envelope unchanged; an existing
// taint value it cannot parse is an error too, never overwritten.
func Stamp(envelope *platformv1.ActionEnvelopeV1, labels []string, classification ...string) error {
	if envelope == nil {
		return ErrInvalidTaint
	}
	add, err := ParseLabels(labels)
	if err != nil {
		return err
	}
	classes := make([]Classification, 0, len(classification))
	for _, raw := range classification {
		c, err := ParseClassification(raw)
		if err != nil {
			return err
		}
		classes = append(classes, c)
	}
	existing, err := Labels(envelope)
	if err != nil {
		return err
	}
	merged := append(slices.Clone(existing), add...)
	slices.Sort(merged)
	merged = slices.Compact(merged)
	joined := join(merged)
	if len(joined) > maxLabelValue {
		return ErrInvalidTaint
	}
	_, hadKey := envelope.Labels[LabelKey]
	if len(merged) > 0 && !hadKey && len(envelope.Labels) >= 32 {
		return ErrInvalidTaint // the envelope admits at most 32 public labels
	}
	if len(merged) > 0 {
		if envelope.Labels == nil {
			envelope.Labels = map[string]string{}
		}
		envelope.Labels[LabelKey] = joined
	}
	for _, c := range classes {
		if !slices.Contains(envelope.Classification, string(c)) {
			envelope.Classification = append(envelope.Classification, string(c))
		}
	}
	return nil
}

// Labels returns the envelope's taint set. An absent key is the empty set; a present
// value that does not parse is ErrInvalidTaint.
func Labels(envelope *platformv1.ActionEnvelopeV1) ([]Label, error) {
	if envelope == nil {
		return nil, ErrInvalidTaint
	}
	value, ok := envelope.Labels[LabelKey]
	if !ok {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	out, err := ParseLabels(parts)
	if err != nil || len(out) != len(parts) || join(out) != value {
		return nil, ErrInvalidTaint // not the canonical sorted, deduplicated form
	}
	return out, nil
}

// Covers reports whether the envelope already carries every given label and the given
// classification level. Anything unparseable is not covered.
func Covers(envelope *platformv1.ActionEnvelopeV1, labels []string, classification string) bool {
	have, err := Labels(envelope)
	if err != nil {
		return false
	}
	want, err := ParseLabels(labels)
	if err != nil {
		return false
	}
	for _, l := range want {
		if !slices.Contains(have, l) {
			return false
		}
	}
	c, err := ParseClassification(classification)
	return err == nil && slices.Contains(envelope.GetClassification(), string(c))
}

// LabeledPII reports whether the envelope carries labeled PII: a classification of
// confidential or above, or the pii label. Unparseable taint or an unknown classification
// counts as PII (fail closed).
func LabeledPII(envelope *platformv1.ActionEnvelopeV1) bool {
	labels, err := Labels(envelope)
	if err != nil {
		return true
	}
	classes := make([]Classification, 0, len(envelope.GetClassification()))
	for _, raw := range envelope.GetClassification() {
		c, err := ParseClassification(raw)
		if err != nil {
			return true
		}
		classes = append(classes, c)
	}
	return IsPII(classes, labels)
}

func join(labels []Label) string {
	parts := make([]string, len(labels))
	for i, l := range labels {
		parts[i] = string(l)
	}
	return strings.Join(parts, ",")
}
