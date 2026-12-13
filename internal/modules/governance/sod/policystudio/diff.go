package policystudio

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
)

// Diff section kinds.
const (
	// DiffKeyed: a list of objects whose items are paired by the template's key fields.
	DiffKeyed = "keyed"
	// DiffSet: a list of scalars compared as a set.
	DiffSet = "set"
	// DiffValue: any other property, compared as a whole.
	DiffValue = "value"
)

// DiffChange is one item or value present on both sides with different content. Key is the
// item's key fields (null for a whole value).
type DiffChange struct {
	Key  json.RawMessage `json:"key"`
	From json.RawMessage `json:"from"`
	To   json.RawMessage `json:"to"`
}

// DiffSection is what changed in one top-level overlay property. Only properties that
// changed have a section.
type DiffSection struct {
	Property  string            `json:"property"`
	Kind      string            `json:"kind"`
	KeyFields []string          `json:"key_fields,omitempty"`
	Added     []json.RawMessage `json:"added"`
	Removed   []json.RawMessage `json:"removed"`
	Changed   []DiffChange      `json:"changed"`
}

// DiffSide names one side of a diff: a published version (Version >= 1), a draft (DraftID),
// or the platform default (Version 0, no draft: an empty overlay).
type DiffSide struct {
	Version        int     `json:"version"`
	DraftID        *string `json:"draft_id"`
	TemplateID     string  `json:"template_id"`
	TemplateDigest string  `json:"template_digest"`
	ContentDigest  string  `json:"content_digest"`
	// SignatureStatus is the control plane's check of a version side as it is stored now:
	// verified, invalid, unknown_key or not_configured (the vocabulary of a version read). It is
	// left out for a draft and for the platform default. Anything but verified means the overlay
	// compared here is not known to be what was published.
	SignatureStatus string `json:"signature_status,omitempty"`
}

// Diff is the structured difference of two overlays.
type Diff struct {
	From DiffSide `json:"from"`
	To   DiffSide `json:"to"`
	// Identical: the overlays are equal and so are the templates. A draft is never identical to
	// a current version that is not verified: proposing it is then not "no change".
	Identical bool `json:"identical"`
	// TemplateChanged: the two sides were written for different template code.
	TemplateChanged bool          `json:"template_changed"`
	Sections        []DiffSection `json:"sections"`
	// Summary is the generated one-line form a change request carries: section names and
	// counts only, never a value. For a draft against a current version that is not verified it
	// opens with SummaryCurrentUnverified, as the change request's summary would.
	Summary string `json:"summary"`
}

const emptyOverlay = `{}`

// diffOverlays compares two canonical overlays. listKeys are the template's key fields.
func diffOverlays(from, to []byte, listKeys map[string][]string) ([]DiffSection, error) {
	var a, b map[string]json.RawMessage
	if err := json.Unmarshal(from, &a); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(to, &b); err != nil {
		return nil, err
	}
	properties := map[string]bool{}
	for p := range a {
		properties[p] = true
	}
	for p := range b {
		properties[p] = true
	}
	names := make([]string, 0, len(properties))
	for p := range properties {
		names = append(names, p)
	}
	slices.Sort(names)
	sections := []DiffSection{}
	for _, property := range names {
		left, hasLeft := a[property]
		right, hasRight := b[property]
		if hasLeft && hasRight && bytes.Equal(left, right) {
			continue
		}
		section := DiffSection{Property: property, Added: []json.RawMessage{}, Removed: []json.RawMessage{}, Changed: []DiffChange{}}
		leftItems, leftList := listOf(left, hasLeft)
		rightItems, rightList := listOf(right, hasRight)
		keys := listKeys[property]
		switch {
		case leftList && rightList && len(keys) > 0 && allObjects(leftItems) && allObjects(rightItems):
			section.Kind, section.KeyFields = DiffKeyed, keys
			old, oldOrder := keyed(leftItems, keys)
			now, nowOrder := keyed(rightItems, keys)
			for _, k := range nowOrder {
				if before, ok := old[k]; !ok {
					section.Added = append(section.Added, now[k])
				} else if !bytes.Equal(before, now[k]) {
					section.Changed = append(section.Changed, DiffChange{Key: json.RawMessage(k), From: before, To: now[k]})
				}
			}
			for _, k := range oldOrder {
				if _, ok := now[k]; !ok {
					section.Removed = append(section.Removed, old[k])
				}
			}
		case leftList && rightList && allScalars(leftItems) && allScalars(rightItems):
			section.Kind = DiffSet
			for _, item := range rightItems {
				if !contains(leftItems, item) {
					section.Added = append(section.Added, item)
				}
			}
			for _, item := range leftItems {
				if !contains(rightItems, item) {
					section.Removed = append(section.Removed, item)
				}
			}
			if len(section.Added) == 0 && len(section.Removed) == 0 {
				// The same members in another order: the list as a whole changed.
				section.Kind = DiffValue
				section.Changed = append(section.Changed, DiffChange{Key: json.RawMessage("null"), From: left, To: right})
			}
		default:
			section.Kind = DiffValue
			switch {
			case !hasLeft:
				section.Added = append(section.Added, right)
			case !hasRight:
				section.Removed = append(section.Removed, left)
			default:
				section.Changed = append(section.Changed, DiffChange{Key: json.RawMessage("null"), From: left, To: right})
			}
		}
		if len(section.Added)+len(section.Removed)+len(section.Changed) == 0 {
			// A keyed list whose items are the same in another order.
			section.Kind = DiffValue
			section.Changed = append(section.Changed, DiffChange{Key: json.RawMessage("null"), From: left, To: right})
		}
		sections = append(sections, section)
	}
	return sections, nil
}

// listOf decodes a JSON array; an absent property is an empty list.
func listOf(raw json.RawMessage, present bool) ([]json.RawMessage, bool) {
	if !present {
		return nil, true
	}
	var items []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &items) != nil {
		return nil, false
	}
	return items, true
}

func allObjects(items []json.RawMessage) bool {
	for _, item := range items {
		if len(item) == 0 || item[0] != '{' {
			return false
		}
	}
	return true
}

func allScalars(items []json.RawMessage) bool {
	for _, item := range items {
		if len(item) == 0 || item[0] == '{' || item[0] == '[' {
			return false
		}
	}
	return true
}

func contains(items []json.RawMessage, item json.RawMessage) bool {
	return slices.ContainsFunc(items, func(other json.RawMessage) bool { return bytes.Equal(other, item) })
}

// keyed indexes items by the canonical JSON object of their key fields, keeping their order.
func keyed(items []json.RawMessage, keys []string) (map[string]json.RawMessage, []string) {
	index := make(map[string]json.RawMessage, len(items))
	order := make([]string, 0, len(items))
	sorted := slices.Sorted(slices.Values(keys))
	for _, item := range items {
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(item, &fields)
		var key strings.Builder
		key.WriteByte('{')
		for i, name := range sorted {
			if i > 0 {
				key.WriteByte(',')
			}
			quoted, _ := json.Marshal(name)
			key.Write(quoted)
			key.WriteByte(':')
			if value, ok := fields[name]; ok {
				key.Write(value)
			} else {
				key.WriteString("null")
			}
		}
		key.WriteByte('}')
		if _, dup := index[key.String()]; !dup {
			order = append(order, key.String())
		}
		index[key.String()] = item
	}
	return index, order
}

// summaryOther is the one fixed word under which a summary counts every section whose
// property the template's schema does not define. No stored key text reaches a summary.
const summaryOther = "other"

// schemaProperties are the property names of the template's overlay schema; none for a
// template the catalogue does not ship.
func schemaProperties(templateID string) map[string]bool {
	tpl, err := policytemplates.Get(templateID)
	if err != nil {
		return nil
	}
	var doc struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(tpl.Schema, &doc) != nil {
		return nil
	}
	known := make(map[string]bool, len(doc.Properties))
	for p := range doc.Properties {
		known[p] = true
	}
	return known
}

// foldUnknown keeps the sections of properties the schema defines and counts all others in
// one trailing section named summaryOther.
func foldUnknown(sections []DiffSection, known map[string]bool) []DiffSection {
	out := make([]DiffSection, 0, len(sections))
	other := DiffSection{Property: summaryOther, Kind: DiffKeyed}
	for _, s := range sections {
		if known[s.Property] {
			out = append(out, s)
			continue
		}
		other.Added = append(other.Added, make([]json.RawMessage, min(1, len(s.Added)))...)
		other.Removed = append(other.Removed, make([]json.RawMessage, min(1, len(s.Removed)))...)
		other.Changed = append(other.Changed, make([]DiffChange, min(1, len(s.Changed)))...)
	}
	if len(other.Added)+len(other.Removed)+len(other.Changed) > 0 {
		out = append(out, other)
	}
	return out
}

// summarize is the generated summary of a diff: section names and counts in a closed alphabet
// (the sod "summary" field), at most 500 characters.
func summarize(sections []DiffSection, templateChanged bool) string {
	return summarizeWithin(sections, templateChanged, 500)
}

// summarizeWithin is summarize with another bound: beyond limit characters the sections are
// only counted.
func summarizeWithin(sections []DiffSection, templateChanged bool, limit int) string {
	var parts []string
	if templateChanged {
		parts = append(parts, "template changed")
	}
	for _, s := range sections {
		switch s.Kind {
		case DiffKeyed:
			parts = append(parts, s.Property+" +"+strconv.Itoa(len(s.Added))+" -"+strconv.Itoa(len(s.Removed))+" ~"+strconv.Itoa(len(s.Changed)))
		case DiffSet:
			parts = append(parts, s.Property+" +"+strconv.Itoa(len(s.Added))+" -"+strconv.Itoa(len(s.Removed)))
		default:
			parts = append(parts, s.Property+" changed")
		}
	}
	if len(parts) == 0 {
		return "no changes"
	}
	summary := strings.Join(parts, "; ")
	if len(summary) > limit {
		summary = strconv.Itoa(len(sections)) + " sections changed"
		if templateChanged {
			summary = "template changed; " + summary
		}
	}
	return summary
}
