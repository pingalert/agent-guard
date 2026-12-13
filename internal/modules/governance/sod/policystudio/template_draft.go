package policystudio

// The rule-template matcher (TemplateMatcherVersion): how a draft from a document is
// written when no model is configured. It reads the document one sentence at a time and
// recognises three sentence patterns:
//
//	deny X when Y        (also "if", "whenever", "unless", "while"; and "deny X" alone)
//	require approval for Z   (also "before"/"to", "Z requires approval")
//	never allow W        (also "do not allow W", "must not allow W", "W is never allowed")
//
// It writes the enforceable form, not code: the base overlay (the tenant's current version or the
// template default) with the capability ids of every unconditional "never allow W" and "deny W"
// added to tool-access's deny_capabilities (a deny wins over every allow rule), and one test case
// per added capability expecting deny. A capability id ("crm.export") is taken only when it is
// exactly an id the overlay schema accepts. Every other recognised sentence is reported as
// not_expressible with its sentence number: a conditional deny (the overlay has no conditions),
// an approval (tool-access has no approval outcome; the hold belongs to the risk gate), and a
// sentence that names no capability id. Nothing is added to the overlay's allow rules. The answer
// has the model's shape ({template_id, overlay, tests, notes}) and goes through the same
// validation.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// maxTemplateSentences bounds the sentences read; maxTemplateRules the rules written.
	maxTemplateSentences = 400
	maxTemplateRules     = 50
	maxRuleCapabilities  = 16
	maxCommentRunes      = 160
	// The fixed principal and resource of a skeleton test case.
	templatePrincipal = "00000000-0000-7000-8000-000000000001"
	templateResource  = "00000000-0000-7000-8000-000000000002"
)

var (
	sentenceBreak = regexp.MustCompile(`[.!?;]+(?:\s+|$)|\r?\n+`)
	bullet        = regexp.MustCompile(`^\s*(?:[-*\x{2022}]|\(?\d{1,3}[.)])\s*`)
	spaces        = regexp.MustCompile(`\s+`)
	// capabilityToken is a capability id: dotted lower-case segments ("crm.export").
	capabilityToken = regexp.MustCompile(`\b[a-z][a-z0-9_-]+(?:\.[a-z0-9_-]{2,})+\b`)

	modal         = `(?:(?:we|the gateway|the platform|agents?|the policy)\s+)?(?:(?:must|should|shall|will|always)\s+)*`
	denyWhen      = regexp.MustCompile(`(?i)^` + modal + `(?:deny|block|refuse)\s+(.+?)\s+(when|if|whenever|unless|while)\s+(.+)$`)
	denyAlways    = regexp.MustCompile(`(?i)^` + modal + `(?:deny|block|refuse)\s+(.+)$`)
	neverAllow    = regexp.MustCompile(`(?i)^` + modal + `(?:never|not|do\s+not|don't|does\s+not|must\s+not)\s+(?:allow|permit)\s+(.+)$`)
	neverAllowed  = regexp.MustCompile(`(?i)^(.+?)\s+(?:is|are|must|should|shall|will)\s+(?:never|not)\s+(?:be\s+)?(?:allowed|permitted)$`)
	approvalFor   = regexp.MustCompile(`(?i)^(?:.*?\s)?requires?\s+(?:(?:a|an|human|manual|explicit|prior)\s+)*approval\s+(?:for|before|to)\s+(.+)$`)
	approvalNeeds = regexp.MustCompile(`(?i)^(.+?)\s+(?:(?:must|should|shall|will|always)\s+)*(?:requires?|needs?)\s+(?:(?:a|an|human|manual|explicit|prior)\s+)*approval$`)
)

// templateRule is one recognised sentence.
type templateRule struct {
	kind         string // "never", "deny" or "approval"
	n            int    // the sentence's number in the document (1-based)
	sentence     string
	capabilities []string
	condition    string // "when Y" for a conditional deny, else ""
}

// splitSentences cuts the document into trimmed sentences without their bullets.
func splitSentences(text string) []string {
	var out []string
	for _, part := range sentenceBreak.Split(text, -1) {
		part = strings.TrimSpace(bullet.ReplaceAllString(part, ""))
		part = spaces.ReplaceAllString(part, " ")
		if part == "" {
			continue
		}
		out = append(out, part)
		if len(out) == maxTemplateSentences {
			break
		}
	}
	return out
}

func capabilitiesIn(phrase string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range capabilityToken.FindAllString(phrase, -1) {
		if !seen[c] && len(out) < maxRuleCapabilities {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// matchSentence recognises one sentence, or reports false.
func matchSentence(n int, s string) (templateRule, bool) {
	rule := templateRule{n: n, sentence: s}
	switch {
	case neverAllow.MatchString(s):
		rule.kind, rule.capabilities = "never", capabilitiesIn(neverAllow.FindStringSubmatch(s)[1])
	case neverAllowed.MatchString(s):
		rule.kind, rule.capabilities = "never", capabilitiesIn(neverAllowed.FindStringSubmatch(s)[1])
	case denyWhen.MatchString(s):
		m := denyWhen.FindStringSubmatch(s)
		rule.kind, rule.capabilities, rule.condition = "deny", capabilitiesIn(m[1]), strings.ToLower(m[2])+" "+m[3]
	case denyAlways.MatchString(s):
		rule.kind, rule.capabilities = "deny", capabilitiesIn(denyAlways.FindStringSubmatch(s)[1])
	case approvalFor.MatchString(s):
		rule.kind, rule.capabilities = "approval", capabilitiesIn(approvalFor.FindStringSubmatch(s)[1])
	case approvalNeeds.MatchString(s):
		rule.kind, rule.capabilities = "approval", capabilitiesIn(approvalNeeds.FindStringSubmatch(s)[1])
	default:
		return templateRule{}, false
	}
	return rule, true
}

// comment makes document text safe for one line of the notes: no control character (so no line
// break), at most maxCommentRunes characters.
func comment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxCommentRunes {
		s = string([]rune(s)[:maxCommentRunes]) + "..."
	}
	return s
}

// overlayCapability is a capability id as the tool-access overlay schema accepts it.
var overlayCapability = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// templateDraft writes the matcher's answer for a document over base, and reports how many
// sentences it recognised and the not_expressible errors (pointer /sentences/n, 1-based).
func templateDraft(base content, title, text string) ([]byte, int, []DocumentError) {
	sentences := splitSentences(text)
	var rules []templateRule
	for i, s := range sentences {
		if rule, ok := matchSentence(i+1, s); ok && len(rules) < maxTemplateRules {
			rules = append(rules, rule)
		}
	}

	overlay := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(base.Overlay))
	dec.UseNumber()
	if err := dec.Decode(&overlay); err != nil {
		overlay = map[string]any{}
	}
	extensible := base.Template.ID == toolAccessID
	denied := map[string]bool{}
	var deny []any
	if list, ok := overlay["deny_capabilities"].([]any); ok {
		for _, c := range list {
			if id, ok := c.(string); ok {
				denied[id] = true
			}
			deny = append(deny, c)
		}
	}

	var errs []DocumentError
	var lines []string
	var tests []map[string]any
	names := map[string]bool{}
	for _, rule := range rules {
		var capabilities []string
		for _, c := range rule.capabilities {
			if overlayCapability.MatchString(c) && len(c) <= 128 {
				capabilities = append(capabilities, c)
			}
		}
		line := fmt.Sprintf("Sentence %d (\"%s\"): ", rule.n, comment(rule.sentence))
		why := ""
		switch {
		case rule.kind == "approval":
			why = "not expressible: the template has no approval outcome (a human-approval hold belongs to the risk gate)."
		case rule.condition != "":
			why = fmt.Sprintf("not expressible: the overlay has no conditions (\"%s\").", comment(rule.condition))
		case len(capabilities) == 0:
			why = "not expressible: it names no capability id such as crm.export."
		case !extensible:
			why = "not expressible: the draft's template " + strconv.Quote(base.Template.ID) + " has no deny list."
		}
		if why != "" {
			errs = append(errs, DocumentError{Code: ErrCodeNotExpressible, Pointer: "/sentences/" + strconv.Itoa(rule.n)})
			lines = append(lines, line+why)
			continue
		}
		var added, already []string
		for _, c := range capabilities {
			if denied[c] {
				already = append(already, c)
			} else {
				denied[c] = true
				deny = append(deny, c)
				added = append(added, c)
			}
			name := cut("deny "+c, 80)
			if rule.kind == "never" {
				name = cut("never allow "+c, 80)
			}
			if names[name] || !caseName.MatchString(name) || len(tests) == MaxCases {
				continue
			}
			names[name] = true
			tests = append(tests, map[string]any{"name": name, "expect": "deny", "input": map[string]any{
				"principal":      map[string]any{"id": templatePrincipal, "type": "PRINCIPAL_TYPE_V1_AGENT"},
				"purpose":        "document.check",
				"capability":     c,
				"resource":       map[string]any{"type": "tool", "id": templateResource},
				"environment":    "local",
				"classification": []string{"internal"},
				"risk":           map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0},
			}})
		}
		if len(added) > 0 {
			line += "deny_capabilities += " + strings.Join(added, ", ")
		}
		if len(already) > 0 {
			if len(added) > 0 {
				line += "; "
			}
			line += "already denied: " + strings.Join(already, ", ")
		}
		lines = append(lines, line+".")
	}
	if len(deny) > 0 {
		overlay["deny_capabilities"] = deny
	}

	notes := fmt.Sprintf("No model is configured for this installation, so the rule-template matcher drafted this overlay from the base "+
		"(the current version or the template default). It recognised %d of %d sentences (the patterns \"deny X when Y\", "+
		"\"require approval for Z\" and \"never allow W\"); only an unconditional deny of a named capability can be put in the overlay.",
		len(rules), len(sentences))
	if len(lines) > 0 {
		notes += "\n" + strings.Join(lines, "\n")
	}
	if tests == nil {
		tests = []map[string]any{}
	}
	raw, err := json.Marshal(map[string]any{"template_id": base.Template.ID, "overlay": overlay, "tests": tests, "notes": cut(notes, MaxNotesBytes)})
	if err != nil {
		return []byte(`{}`), len(rules), errs
	}
	return raw, len(rules), errs
}
