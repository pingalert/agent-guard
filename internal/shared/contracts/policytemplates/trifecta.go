package policytemplates

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

// The trifecta overlay's tool lists, generated from tool attributes (review item).
//
// The tool-history template denies an egress tool once the agent's history holds a sensitive-read
// tool. Its overlay names both lists, and until an operator wrote them by hand. A tool
// version now carries approved output and egress attributes (tool_version_attributes), so
// the lists can be derived from them. This file is the derivation, as pure functions: it reads
// no database and writes none. The overlay is rendered when a draft is built, not at build time:
// the attributes are a tenant's own, approved at run time through a change request, and a
// published policy version signs the overlay it holds (internal/shared/contracts/policyversion), so the
// lists have to be in the overlay before it is signed. policy.rego, overlay.schema.json and
// template.json are not touched: a change to any of them moves the template digest that every
// published version of the template is bound to (schema_pin_test.go).
//
// A tool is a sensitive-read tool when any of its versions reads private data or has an output
// classified confidential or above, and an egress tool when any of its versions reaches an
// external destination: the caller names the version it runs, so one risky version is enough. A
// version whose attributes are not approved, or whose classification is not one of the four
// levels, reads as the worst case, in both lists (fail closed, as unset attributes do).
// ingests_untrusted_content feeds no list: the template's rule has two legs, and the untrusted
// leg is the run taint of.

// ErrTrifecta: the tool attributes cannot be turned into lists (none were read, a tool name is not a
// capability name, a version number is below 1, or a list would pass the overlay's 200 items). The
// generator never drops a tool to make a list fit.
var ErrTrifecta = errors.New("templates: invalid tool attributes")

const (
	// AttributesApproved is the only state whose values the generator reads
	// (internal/modules/governance/tool AttributesApproved).
	AttributesApproved = "approved"
	// TrifectaTemplateID is the template whose overlay the lists go into.
	TrifectaTemplateID = "tool-history"

	propSensitiveReadTools = "sensitive_read_tools"
	propEgressTools        = "egress_tools"
	// maxToolList is the overlay schema's maxItems of both lists.
	maxToolList = 200
	// sensitiveFromLevel is the index in trifectaLevels of the lowest level that reads as sensitive.
	sensitiveFromLevel = 2
)

// trifectaLevels are the output classifications, lowest first: the taint levels of internal/shared/taint.
var trifectaLevels = []string{"public", "internal", "confidential", "secret"}

var toolNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// ToolVersionAttributes is one tool version as the generator reads it. A caller passes every
// version of every tool it wants listed, with State and the values as the registry reports them.
// A callable capability with no version here is in no list and reads as benign, so a caller must
// pass every callable capability of the tenant, with a missing attribute row as an unset version.
type ToolVersionAttributes struct {
	Tool                 string
	Ordinal              int
	State                string
	OutputClassification string
	ReadsPrivateData     bool
	ExternalEgress       bool
}

// level is the output classification's index; ok is false for a version whose attributes are not approved or
// whose classification is not a known level.
func (a ToolVersionAttributes) level() (level int, ok bool) {
	if a.State != AttributesApproved {
		return 0, false
	}
	level = slices.Index(trifectaLevels, a.OutputClassification)
	return level, level >= 0
}

func (a ToolVersionAttributes) sensitiveRead() bool {
	level, ok := a.level()
	return !ok || a.ReadsPrivateData || level >= sensitiveFromLevel
}

func (a ToolVersionAttributes) egress() bool {
	_, ok := a.level()
	return !ok || a.ExternalEgress
}

// TrifectaLists are the two lists of a tool-history overlay, sorted and without duplicates.
type TrifectaLists struct {
	SensitiveReadTools []string
	EgressTools        []string
}

// GenerateTrifectaLists derives the lists. No version at all is an error (an unreadable source must not
// read as "no risky tool"), and so is any version with a name that is not a capability name or an ordinal
// below 1.
func GenerateTrifectaLists(versions []ToolVersionAttributes) (TrifectaLists, error) {
	if len(versions) == 0 {
		return TrifectaLists{}, ErrTrifecta
	}
	var sensitive, egress []string
	for _, v := range versions {
		if len(v.Tool) > 128 || !toolNamePattern.MatchString(v.Tool) || v.Ordinal < 1 {
			return TrifectaLists{}, ErrTrifecta
		}
		if v.sensitiveRead() {
			sensitive = append(sensitive, v.Tool)
		}
		if v.egress() {
			egress = append(egress, v.Tool)
		}
	}
	lists := TrifectaLists{SensitiveReadTools: sortedUnique(sensitive), EgressTools: sortedUnique(egress)}
	if len(lists.SensitiveReadTools) > maxToolList || len(lists.EgressTools) > maxToolList {
		return TrifectaLists{}, ErrTrifecta
	}
	return lists, nil
}

func sortedUnique(names []string) []string {
	out := append([]string{}, names...)
	slices.Sort(out)
	return slices.Compact(out)
}

// ApplyTrifectaLists adds the generated lists to a tool-history overlay and returns the canonical overlay.
// It only adds: a tool the overlay already lists stays listed, so a hand-written entry is never
// loosened. To shrink a list when attributes were lowered, the caller removes the two properties
// from the overlay before applying; the draft's diff then shows the change. The overlay must be valid
// for the template before and after (ErrOverlay otherwise, including a list that passes 200 items).
func ApplyTrifectaLists(overlay []byte, lists TrifectaLists) ([]byte, error) {
	tpl, err := Get(TrifectaTemplateID)
	if err != nil {
		return nil, err
	}
	if _, _, err = tpl.Validate(overlay); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(overlay))
	var doc map[string]any
	if err = dec.Decode(&doc); err != nil {
		return nil, ErrOverlay
	}
	for property, generated := range map[string][]string{propSensitiveReadTools: lists.SensitiveReadTools, propEgressTools: lists.EgressTools} {
		names := slices.Clone(generated)
		existing, _ := doc[property].([]any)
		for _, item := range existing {
			name, _ := item.(string)
			names = append(names, name)
		}
		merged := sortedUnique(names)
		items := make([]any, len(merged))
		for i, name := range merged {
			items[i] = name
		}
		doc[property] = items
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, ErrOverlay
	}
	canonical, _, err := tpl.Validate(raw)
	return canonical, err
}
