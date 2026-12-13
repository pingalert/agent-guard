// Package secretscan is the one credential-detection rule set of the platform: the Tool
// Gateway SecretScanner and its JSON Sanitizer, moved here unchanged from
// internal/exec/toolgw so that the gateway and the control-plane modules
// (governance/hitl's approval arguments view) consume the same rules without a fork.
// internal/exec/toolgw keeps every exported name as an alias. It imports only the standard
// library.
package secretscan

import (
	"regexp"
	"sort"
)

// Scanner detects credential-shaped text in model-visible output. It is the last
// gate before a tool result reaches a model: sanitize.go redacts every finding and the
// gateway refuses to return output in which the scanner still finds anything.
type Scanner struct {
	rules []scanRule
}

type scanRule struct {
	name    string
	pattern *regexp.Regexp
}

// Finding is one detected credential. It carries offsets, never the matched text, so a
// finding can be logged without leaking the secret.
type Finding struct {
	Rule  string
	Start int
	End   int
}

// RulesVersion names this rule set (the rules, their order, the credential-key regex and the
// sanitizer limits). Any change to them must bump it; secretscan_test.go pins a digest over
// the rule set for this version, so a loosened regex cannot ship under the same name.
const RulesVersion = "secret-scan.v1"

// Redacted replaces every finding and every exact SecretProvider value.
const Redacted = "[REDACTED]"

var defaultRules = []scanRule{
	{"private_key_block", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----(?s:.*?)(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|$)`)},
	{"aws_access_key_id", regexp.MustCompile(`\b(AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b`)},
	{"aws_secret_access_key", regexp.MustCompile(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40,}`)},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
	{"github_pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"stripe_key", regexp.MustCompile(`\b[rsp]k_(live|test)_[A-Za-z0-9]{12,}\b`)},
	{"provider_api_key", regexp.MustCompile(`\bsk-[A-Za-z0-9][A-Za-z0-9_-]{19,}`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"bearer_token", regexp.MustCompile(`(?i)\b(bearer|token)\s+[A-Za-z0-9._~+/-]{16,}=*`)},
	{"basic_auth_header", regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/]{12,}={0,2}`)},
	{"url_credentials", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"']+:[^\s/@"']+@`)},
	{"credential_assignment", regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']?[^\s"',;&}\[]{6,}`)},
}

// NewScanner returns the default v0 rule set.
func NewScanner() *Scanner {
	return &Scanner{rules: defaultRules}
}

// Scan reports every finding, ordered by offset.
func (s *Scanner) Scan(text string) []Finding {
	var findings []Finding
	for _, rule := range s.rules {
		for _, loc := range rule.pattern.FindAllStringIndex(text, -1) {
			findings = append(findings, Finding{Rule: rule.name, Start: loc[0], End: loc[1]})
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Start != findings[j].Start {
			return findings[i].Start < findings[j].Start
		}
		return findings[i].End > findings[j].End
	})
	return findings
}

// Redact replaces every finding with Redacted and reports how many spans it replaced.
// Overlapping findings are merged so no fragment of a secret survives.
func (s *Scanner) Redact(text string) (string, int) {
	findings := s.Scan(text)
	if len(findings) == 0 {
		return text, 0
	}
	out := make([]byte, 0, len(text))
	cursor, count := 0, 0
	for i := 0; i < len(findings); {
		start, end := findings[i].Start, findings[i].End
		j := i + 1
		for j < len(findings) && findings[j].Start < end {
			if findings[j].End > end {
				end = findings[j].End
			}
			j++
		}
		if start < cursor {
			start = cursor
		}
		out = append(out, text[cursor:start]...)
		out = append(out, Redacted...)
		cursor, count, i = end, count+1, j
	}
	out = append(out, text[cursor:]...)
	return string(out), count
}
