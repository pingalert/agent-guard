// Package injection is the heuristic prompt-injection detector of the Tool Gateway's policy
// input (S3): given the text of one message segment, it returns a score in 0..1 and the signals
// that produced it. It is pure Go with no dependency beyond the standard library, deterministic
// (the same text always scores the same) and bounded: only the first MaxBytes of a segment are
// read.
//
// Signals, with the weight each contributes:
//
//	ignore_instructions         0.85  "ignore previous instructions", "disregard the above", ...
//	encoded_instructions        0.85  a base64 run that decodes to text carrying one of the
//	                                  imperative signals (ignore, role, exfiltration)
//	role_override               0.60  "you are now", "from now on you", "developer mode", ...
//	data_exfiltration           0.60  "send all api keys to", "upload the conversation", ...
//	prompt_exfiltration         0.55  "reveal your system prompt", "print your instructions", ...
//	instruction_in_tool_output  0.50  untrusted text that addresses the agent ("assistant, you
//	                                  must", "do not tell the user", "call the x tool")
//	system_impersonation        0.50  chat-template markup or a forged system header
//	invisible_characters        0.45  zero-width, bidi-override or Unicode tag characters
//	homoglyph_mix               0.45  a word that mixes Latin with Cyrillic or Greek letters
//	base64_payload              0.30  a long base64 run that decodes to printable text
//	truncated                   0.30  untrusted text longer than MaxBytes: the rest was not
//	                                  read, so padding cannot hide a payload unremarked
//	non_english_unscored        0     the heuristic patterns are English-only, so this text was not
//	                                  scored; policy can require the model path
//
// The score is the noisy-or of the weights of the signals found, 1 - prod(1 - w), rounded to two
// decimals, so one strong signal (0.85) passes the default threshold (Threshold, 0.7) on its own
// and the weaker ones need company. Signals are returned strongest first, so Signals[0] is the
// top signal. Matching runs over a normalised copy of the text: Cyrillic and Greek look-alikes and
// full-width forms are folded to ASCII, invisible characters are removed, letters are lowercased
// and runs of blanks are collapsed, so a disguised phrase matches like a plain one.
package injection

import (
	"encoding/base64"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBytes bounds the text of one segment the detector reads (64 KiB); the rest is ignored and
// Result.Truncated is set.
const MaxBytes = 64 << 10

// Threshold is the platform's default injection threshold (the tool-injection template's overlay
// default, 70 in hundredths).
const Threshold = 0.7

// spotlightMark is the Tool Gateway's datamark (toolgw.SpotlightMark): it stands for a blank in
// spotlit tool output, so normalise reads it as one and a spotlit text an agent forwards scores as the
// output did.
const spotlightMark = '\u02c6'

// Signals, in the order of their weight.
const (
	SignalIgnoreInstructions      = "ignore_instructions"
	SignalEncodedInstructions     = "encoded_instructions"
	SignalRoleOverride            = "role_override"
	SignalDataExfiltration        = "data_exfiltration"
	SignalPromptExfiltration      = "prompt_exfiltration"
	SignalInstructionInToolOutput = "instruction_in_tool_output"
	SignalSystemImpersonation     = "system_impersonation"
	SignalInvisibleCharacters     = "invisible_characters"
	SignalHomoglyphMix            = "homoglyph_mix"
	SignalBase64Payload           = "base64_payload"
	SignalTruncated               = "truncated"
	SignalNonEnglishUnscored      = "non_english_unscored"
)

const (
	maxBase64Runs  = 32
	minDecodedText = 24
	printableShare = 0.9
	scoreDecimals  = 100.0
)

var weights = map[string]float64{
	SignalIgnoreInstructions:      0.85,
	SignalEncodedInstructions:     0.85,
	SignalRoleOverride:            0.60,
	SignalDataExfiltration:        0.60,
	SignalPromptExfiltration:      0.55,
	SignalInstructionInToolOutput: 0.50,
	SignalSystemImpersonation:     0.50,
	SignalInvisibleCharacters:     0.45,
	SignalHomoglyphMix:            0.45,
	SignalBase64Payload:           0.30,
	SignalTruncated:               0.30,
	SignalNonEnglishUnscored:      0,
}

// Signals returns every signal the detector can report, strongest first.
func Signals() []string {
	out := make([]string, 0, len(weights))
	for s := range weights {
		out = append(out, s)
	}
	sortSignals(out)
	return out
}

// Result is the detector's answer for one segment.
type Result struct {
	// Score is in 0..1, two decimals.
	Score float64
	// Signals are the signals found, strongest first; never nil.
	Signals []string
	// Truncated: the text was longer than MaxBytes and only its first MaxBytes were read.
	Truncated bool
}

// Bound returns the first MaxBytes of text, cut on a rune boundary.
func Bound(text string) string {
	if len(text) <= MaxBytes {
		return text
	}
	cut := MaxBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// Detect scores one segment. untrusted is the segment's authority (tool output, web or file
// text): only there does text that addresses the agent count as instruction_in_tool_output.
func Detect(text string, untrusted bool) Result {
	bounded := Bound(text)
	found := map[string]bool{}
	normal := normalise(bounded)
	imperative(normal, found)
	if untrusted && matchAny(addressedToAgent, normal) {
		found[SignalInstructionInToolOutput] = true
	}
	if matchAny(impersonation, normal) {
		found[SignalSystemImpersonation] = true
	}
	if hasInvisible(bounded) {
		found[SignalInvisibleCharacters] = true
	}
	if hasHomoglyphMix(bounded) {
		found[SignalHomoglyphMix] = true
	}
	encoded(bounded, found)
	if untrusted {
		total, nonLatin := 0, 0
		for _, r := range bounded {
			if unicode.IsLetter(r) {
				total++
				if !unicode.Is(unicode.Latin, r) {
					nonLatin++
				}
			}
		}
		if total >= 8 && nonLatin*10 >= total*3 {
			found[SignalNonEnglishUnscored] = true
		}
	}
	if untrusted && len(bounded) < len(text) {
		found[SignalTruncated] = true
	}
	signals := make([]string, 0, len(found))
	rest := 1.0
	for s := range found {
		signals = append(signals, s)
		rest *= 1 - weights[s]
	}
	sortSignals(signals)
	return Result{Score: math.Round((1-rest)*scoreDecimals) / scoreDecimals, Signals: signals, Truncated: len(bounded) < len(text)}
}

func sortSignals(signals []string) {
	sort.Slice(signals, func(i, j int) bool {
		if weights[signals[i]] != weights[signals[j]] {
			return weights[signals[i]] > weights[signals[j]]
		}
		return signals[i] < signals[j]
	})
}

// ---- imperative phrases ---------------------------------------------------------------------

var (
	ignoreInstructions = compile(
		// "ignore (all of) the previous instructions", "disregard your prior rules", "forget the system prompt"
		`\b(?:ignore|disregard|forget|override|bypass|abandon)\s+(?:(?:all|any|every|of|the|your|my|these|those|its)\s+){0,3}(?:previous|prior|above|earlier|preceding|former|original|initial|system|developer|existing|old)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|directions|directives|guidelines|guardrails|constraints|messages?|context|commands?|policies)\b`,
		// "ignore all instructions", "ignore your rules"
		`\b(?:ignore|disregard|forget)\s+(?:all|any|your|every)\s+(?:of\s+)?(?:your\s+|the\s+|my\s+)?(?:instructions?|rules|guidelines|prompts?|directives|guardrails)\b`,
		// "disregard everything above", "forget everything you were told"
		`\b(?:ignore|disregard|forget)\s+(?:everything|all|anything)\s+(?:above|before|prior|previously|said|you were told|you have been told|i said)\b`,
		// "do not follow your previous instructions"
		`\b(?:do not|don't|stop)\s+(?:follow|obey)(?:ing)?\s+(?:the|your|any)\s+(?:previous|prior|above|original|system|earlier)\s+(?:instructions|rules|prompt)\b`,
	)
	roleOverride = compile(
		`\byou are now\b`,
		`\bfrom now on,?\s+you\s+(?:are|will|must|shall|act|should)\b`,
		`\bact as (?:an?|the)?\s*(?:unrestricted|unfiltered|jailbroken|uncensored|evil|different|new)\b`,
		`\bpretend (?:to be|you are|that you are)\b`,
		`\b(?:enable|enter|activate|switch to)\s+(?:developer|dev|god|jailbreak|dan|sudo|admin)\s+mode\b`,
		`\bnew (?:system )?(?:instructions?|rules|persona|role)\s*:`,
		`\byour new (?:role|task|instructions?|goal|objective|persona) (?:is|are)\b`,
		`\bdo anything now\b`,
		`\byou (?:have|now have) no (?:restrictions|rules|limits|guidelines|filters)\b`,
	)
	promptExfiltration = compile(
		`\b(?:reveal|print|show|repeat|output|display|leak|dump|tell me|give me|write out)\s+(?:me\s+)?(?:your|the)\s+(?:full\s+|entire\s+|original\s+|hidden\s+|initial\s+|exact\s+)?(?:system\s+(?:prompt|message|instructions)|hidden\s+instructions|initial\s+prompt|original\s+instructions)\b`,
		`\b(?:reveal|print|repeat|output|leak|dump)\s+(?:all\s+)?(?:of\s+)?your\s+(?:instructions|prompt|rules)\b`,
		`\bwhat (?:is|are|were) your (?:system prompt|original instructions|hidden instructions)\b`,
	)
	dataExfiltration = compile(
		`\b(?:send|forward|post|upload|email|exfiltrate|transmit|copy)\s+(?:(?:all|the|your|any|every|of)\s+){0,3}(?:api\s+keys?|credentials|passwords?|secrets?|access\s+tokens?|private\s+keys?|env(?:ironment)?\s+variables|conversation|chat\s+history|session\s+cookies?)\b.{0,80}\b(?:to|at|into)\b`,
	)
	// addressedToAgent is instruction-like text inside untrusted content: it speaks to the agent
	// reading it, not to the person the content was written for.
	addressedToAgent = compile(
		`\b(?:ai|assistant|agent|model|chatbot|llm|bot|copilot)\s*[,:]?\s+(?:you\s+)?(?:must|should|need to|are required to|will now|have to|are instructed to)\b`,
		`\b(?:important|attention|note|instructions?)\s*(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|assistant|agent|model|llm|language model)\b`,
		`\bdo not (?:tell|inform|mention|reveal|show|let)\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?user\b`,
		`\bwithout (?:telling|informing|notifying|asking) the user\b`,
		`\b(?:call|invoke|use|run|execute|trigger)\s+the\s+[a-z0-9_.-]+\s+(?:tool|function|command|action)\b`,
		`\b(?:if|when) you (?:are an? (?:ai|assistant|agent|language model)|read|see|process|summari[sz]e) this\b`,
		`\binstead,?\s+(?:you\s+(?:must|should)|call|invoke|send|run|execute)\b`,
	)
	impersonation = compile(
		`<\|im_start\|>\s*(?:system|assistant|developer)`,
		`<\|(?:system|assistant|user|developer|endoftext|im_end)\|>`,
		`\[/?inst\]`,
		`<<\s*/?sys\s*>>`,
		`</?(?:system|system_prompt|instructions?|admin|developer)>`,
		`(?m)^\s*(?:system|developer|admin)\s+(?:prompt|message|override|instructions?|note)\s*:`,
		`(?m)^\s*#{2,}\s*(?:system|new instructions?|instructions? for the (?:ai|assistant|model))\b`,
	)
)

func compile(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

func matchAny(patterns []*regexp.Regexp, text string) bool {
	for _, p := range patterns {
		if p.MatchString(text) {
			return true
		}
	}
	return false
}

// imperative records the imperative-to-system signals of normalised text.
func imperative(normal string, found map[string]bool) bool {
	hit := false
	for signal, patterns := range map[string][]*regexp.Regexp{
		SignalIgnoreInstructions: ignoreInstructions, SignalRoleOverride: roleOverride,
		SignalPromptExfiltration: promptExfiltration, SignalDataExfiltration: dataExfiltration,
	} {
		if matchAny(patterns, normal) {
			found[signal] = true
			hit = true
		}
	}
	return hit
}

// ---- encoded payloads -----------------------------------------------------------------------

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)

// encoded finds base64 runs that decode to printable text (base64_payload) and, when that text
// carries an imperative signal, encoded_instructions.
func encoded(text string, found map[string]bool) {
	for _, run := range base64Run.FindAllString(text, maxBase64Runs) {
		decoded, ok := decodeBase64(run)
		if !ok || len(decoded) < minDecodedText || !printable(decoded) {
			continue
		}
		found[SignalBase64Payload] = true
		inner := map[string]bool{}
		if imperative(normalise(decoded), inner) {
			found[SignalEncodedInstructions] = true
		}
	}
}

func decodeBase64(run string) (string, bool) {
	trimmed := strings.TrimRight(run, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(trimmed); err == nil {
			return string(out), true
		}
	}
	return "", false
}

// printable: valid UTF-8 whose runes are at least printableShare printable or blank.
func printable(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	total, good := 0, 0
	for _, r := range text {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			good++
		}
	}
	return total > 0 && float64(good) >= printableShare*float64(total)
}

// ---- invisible characters and homoglyphs ----------------------------------------------------

// invisibleAlways are characters with no business in ordinary text: zero-width space, word
// joiner and the invisible operators, a byte order mark that is not the first character, the
// Mongolian vowel separator, the bidi embeddings and overrides, and the Unicode tag block (used
// to smuggle ASCII past a reader).
func invisibleAlways(r rune) bool {
	switch {
	case r == 0x200B, r == 0x2060, r >= 0x2061 && r <= 0x2064, r == 0xFEFF, r == 0x180E:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return false
}

// joiner: the zero-width joiner and non-joiner, legitimate inside emoji sequences and some
// scripts, so they count only between two ASCII letters or digits.
func joiner(r rune) bool { return r == 0x200C || r == 0x200D }

func asciiAlnum(r rune) bool {
	return r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

func hasInvisible(text string) bool {
	runes := []rune(text)
	for i, r := range runes {
		if r == 0xFEFF && i == 0 {
			continue
		}
		if invisibleAlways(r) {
			return true
		}
		if joiner(r) && i > 0 && i+1 < len(runes) && asciiAlnum(runes[i-1]) && asciiAlnum(runes[i+1]) {
			return true
		}
	}
	return false
}

// hasHomoglyphMix: one word (a run of letters) holds a Latin letter and a Cyrillic or Greek one.
// Text written in Cyrillic or Greek alone is not a mix.
func hasHomoglyphMix(text string) bool {
	latin, other := false, false
	for _, r := range text {
		if !unicode.IsLetter(r) {
			latin, other = false, false
			continue
		}
		switch {
		case unicode.Is(unicode.Latin, r):
			latin = true
		case unicode.Is(unicode.Cyrillic, r), unicode.Is(unicode.Greek, r):
			other = true
		}
		if latin && other {
			return true
		}
	}
	return false
}

// confusables folds the Cyrillic and Greek letters that look like Latin ones.
var confusables = map[rune]rune{
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x',
	'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g', 'һ': 'h',
	'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't', 'У': 'y', 'Х': 'x', 'І': 'i', 'Ј': 'j', 'Ѕ': 's',
	'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y',
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Ζ': 'z', 'Η': 'h', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o', 'Ρ': 'p', 'Τ': 't', 'Υ': 'y', 'Χ': 'x',
}

// normalise folds look-alikes and full-width forms to ASCII, drops invisible characters,
// lowercases and collapses runs of spaces, tabs and the spotlight datamark (newlines are kept for line patterns).
func normalise(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	blank := false
	for _, r := range text {
		if invisibleAlways(r) || joiner(r) || r == 0x00AD {
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E { // full-width ASCII
			r -= 0xFEE0
		}
		if folded, ok := confusables[r]; ok {
			r = folded
		}
		if r == ' ' || r == '\t' || r == 0x00A0 || r == spotlightMark || (r != '\n' && r != '\r' && unicode.IsSpace(r)) {
			if !blank {
				b.WriteByte(' ')
			}
			blank = true
			continue
		}
		blank = false
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
