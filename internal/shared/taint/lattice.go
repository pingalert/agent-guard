package taint

import (
	"slices"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// Label lattice. Classification levels form the total order
// public < internal < confidential < secret; Join is the least upper bound. A Taint is a
// point of the run-taint lattice: the set of classification levels and the set of taint
// labels an AgentRun has seen. Taint.Join is set union, so propagation is monotonic:
// joining never lowers a level and never removes a label.
//
// CheckFlow is the information-flow rule (mirrored exactly by
// policies/governance/taint_ifc.rego): a destination with visibility=public receives
// nothing whose level is secret or that carries the pii label. Everything it cannot
// classify is a deny (fail closed).

// Destination visibility: public is a third-party or public model provider/tool;
// private is tenant-controlled. There is no other value.
type Visibility string

const (
	VisibilityPublic  Visibility = "public"
	VisibilityPrivate Visibility = "private"
)

// Flow deny reasons. They are fixed, content-free strings safe for audit, events, logs
// and the public 403 body. The Rego bundle uses the same strings.
const (
	ReasonDestinationInvalid    = "destination_invalid"
	ReasonDestinationUnknown    = "destination_unknown"
	ReasonVisibilityUnknown     = "visibility_unknown"
	ReasonClassificationUnknown = "classification_unknown"
	ReasonTaintInvalid          = "taint_invalid"
	ReasonSecretToPublic        = "secret_to_public"
	ReasonPIIToPublic           = "pii_to_public"
	// ReasonVisibilityMismatch: the caller's visibility hint disagrees with the registry.
	ReasonVisibilityMismatch = "visibility_mismatch"
)

// FlowReasons lists every deny reason CheckFlow and the IFC decision may return.
var FlowReasons = []string{ReasonDestinationInvalid, ReasonDestinationUnknown, ReasonVisibilityUnknown,
	ReasonClassificationUnknown, ReasonTaintInvalid, ReasonSecretToPublic, ReasonPIIToPublic, ReasonVisibilityMismatch}

// Join returns the least upper bound of two levels. An unknown level is ErrInvalidTaint:
// the lattice never guesses where something it cannot classify belongs.
func Join(a, b Classification) (Classification, error) {
	if !a.known() || !b.known() {
		return "", ErrInvalidTaint
	}
	if a.Rank() >= b.Rank() {
		return a, nil
	}
	return b, nil
}

// JoinAll joins one or more levels; no level at all is ErrInvalidTaint.
func JoinAll(levels ...Classification) (Classification, error) {
	if len(levels) == 0 {
		return "", ErrInvalidTaint
	}
	out := levels[0]
	for _, l := range levels {
		var err error
		if out, err = Join(out, l); err != nil {
			return "", err
		}
	}
	return out, nil
}

// Leq reports a <= b in the lattice; any unknown level is false.
func Leq(a, b Classification) bool {
	return a.known() && b.known() && a.Rank() <= b.Rank()
}

func (c Classification) known() bool {
	_, ok := ranks[c]
	return ok
}

// Taint is the canonical run taint: Classes sorted by rank and Labels sorted, both
// deduplicated. Build one with NewTaint or FromEnvelope.
type Taint struct {
	Classes []Classification `json:"classification"`
	Labels  []Label          `json:"labels"`
}

// NewTaint parses levels (case-insensitive) and labels into a canonical Taint. At least
// one level is required: an unclassified taint cannot be placed in the lattice.
func NewTaint(classification, labels []string) (Taint, error) {
	if len(classification) == 0 {
		return Taint{}, ErrInvalidTaint
	}
	classes := make([]Classification, 0, len(classification))
	for _, raw := range classification {
		c, err := ParseClassification(raw)
		if err != nil {
			return Taint{}, err
		}
		classes = append(classes, c)
	}
	parsed, err := ParseLabels(labels)
	if err != nil {
		return Taint{}, err
	}
	return canonical(classes, parsed), nil
}

// FromEnvelope reads the envelope's taint: classification[] (at least one known level)
// and labels["taint"] (canonical form). Anything else is ErrInvalidTaint.
func FromEnvelope(envelope *platformv1.ActionEnvelopeV1) (Taint, error) {
	if envelope == nil {
		return Taint{}, ErrInvalidTaint
	}
	labels, err := Labels(envelope)
	if err != nil {
		return Taint{}, err
	}
	raw := make([]string, len(labels))
	for i, l := range labels {
		raw[i] = string(l)
	}
	return NewTaint(envelope.GetClassification(), raw)
}

func canonical(classes []Classification, labels []Label) Taint {
	cs := slices.Clone(classes)
	slices.SortFunc(cs, func(a, b Classification) int { return a.Rank() - b.Rank() })
	ls := slices.Clone(labels)
	slices.Sort(ls)
	return Taint{Classes: slices.Compact(cs), Labels: slices.Compact(ls)}
}

// Join is set union of levels and labels: the least upper bound in the run-taint lattice.
func (t Taint) Join(o Taint) Taint {
	return canonical(append(slices.Clone(t.Classes), o.Classes...), append(slices.Clone(t.Labels), o.Labels...))
}

// Leq reports that every level and label of t is in o.
func (t Taint) Leq(o Taint) bool {
	for _, c := range t.Classes {
		if !slices.Contains(o.Classes, c) {
			return false
		}
	}
	for _, l := range t.Labels {
		if !slices.Contains(o.Labels, l) {
			return false
		}
	}
	return true
}

// Equal reports the same levels and labels.
func (t Taint) Equal(o Taint) bool { return t.Leq(o) && o.Leq(t) }

// Level is the join of the taint's levels; an empty or unknown level set is "".
func (t Taint) Level() Classification {
	l, err := JoinAll(t.Classes...)
	if err != nil {
		return ""
	}
	return l
}

// validReason is "" for a well-formed taint: at least one level, every level known, every
// label in the label grammar.
func (t Taint) validReason() string {
	if t.Level() == "" {
		return ReasonClassificationUnknown
	}
	for _, l := range t.Labels {
		if p, err := ParseLabel(string(l)); err != nil || p != l {
			return ReasonTaintInvalid
		}
	}
	return ""
}

// CheckFlow decides whether a taint may flow to a destination of the given visibility.
// It returns "" to allow and a fixed reason to deny. Order: registration (empty
// visibility means the destination is not registered), visibility, classification,
// labels, then the flow rule: public receives nothing secret and nothing labeled pii.
func CheckFlow(t Taint, visibility Visibility) string {
	switch visibility {
	case "":
		return ReasonDestinationUnknown
	case VisibilityPublic, VisibilityPrivate:
	default:
		return ReasonVisibilityUnknown
	}
	if reason := t.validReason(); reason != "" {
		return reason
	}
	if visibility == VisibilityPublic {
		if Leq(Secret, t.Level()) {
			return ReasonSecretToPublic
		}
		if slices.Contains(t.Labels, PII) {
			return ReasonPIIToPublic
		}
	}
	return ""
}

// ParseVisibility accepts exactly "public" or "private".
func ParseVisibility(raw string) (Visibility, error) {
	switch v := Visibility(raw); v {
	case VisibilityPublic, VisibilityPrivate:
		return v, nil
	}
	return "", ErrInvalidTaint
}
