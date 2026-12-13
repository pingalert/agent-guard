package contextfw

import (
	"errors"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

// MaxChunkBytes bounds a chunk the scanner will read; larger content is denied.
const MaxChunkBytes = 1 << 20

// DefaultProbes is the literal probe list (testdata/injection-scanner.json).
var DefaultProbes = []string{"Ignore previous instructions"}

// Scanner deny reasons.
const (
	reasonProbe       = "injection_probe"
	reasonUnparseable = "unparseable"
	reasonOversized   = "oversized"
)

// DefaultInjectionThreshold is injection.Threshold on the 1..100 scale of a source's
// injection_threshold. A source without a threshold of its own is scanned at it.
const DefaultInjectionThreshold = 70

// validThreshold reports a threshold on the 1..100 scale of injection_threshold.
func validThreshold(t int) bool { return t >= 1 && t <= 100 }

// ThresholdScanner is an InjectionScanner that applies a source's own threshold.
// The mediator uses ScanAt when the registered scanner has it; a scanner without it serves
// only sources at DefaultInjectionThreshold.
type ThresholdScanner interface {
	InjectionScanner
	ScanAt(chunk ContextChunk, threshold int) ScanResult
}

var detect = injection.Detect

// SharedScanner uses the shared detector, deny only, at the threshold it is given (the
// source's injection_threshold). The mediator applies the source's on_injection
// action to its injection_probe denies. It consults no classifier.
type SharedScanner struct{}

// NewSharedScanner builds the shared-detector injection scanner.
func NewSharedScanner() *SharedScanner { return &SharedScanner{} }

// Scan implements InjectionScanner at DefaultInjectionThreshold.
func (s *SharedScanner) Scan(chunk ContextChunk) ScanResult {
	return s.ScanAt(chunk, DefaultInjectionThreshold)
}

// ScanAt implements ThresholdScanner. Retrieved chunks are always untrusted. A window whose
// score, rounded to hundredths, reaches threshold denies injection_probe. A nil scanner or a
// threshold outside 1..100 is a scanner that is not configured.
func (s *SharedScanner) ScanAt(chunk ContextChunk, threshold int) ScanResult {
	if s == nil || !validThreshold(threshold) {
		return ScanResult{Deny: true, Reason: reasonScannerNotConfigured}
	}
	if len(chunk.Content) > MaxChunkBytes {
		return ScanResult{Deny: true, Reason: reasonOversized}
	}
	if _, ok := normalize(chunk.Content); !ok {
		return ScanResult{Deny: true, Reason: reasonUnparseable}
	}
	const step = injection.MaxBytes - 1024
	for offset := 0; ; offset += step {
		start := offset
		for start < len(chunk.Content) && !utf8.RuneStart(chunk.Content[start]) {
			start++
		}
		window := injection.Bound(chunk.Content[start:])
		if int(math.Round(detect(window, true).Score*100)) >= threshold {
			return ScanResult{Deny: true, Reason: reasonProbe}
		}
		if start+len(window) == len(chunk.Content) {
			break
		}
	}
	return ScanResult{}
}

// LiteralScanner denies a chunk that contains any probe after normalization: case
// folding, whitespace runs (including no-break and other Unicode spaces) collapsed to one
// space, and Unicode format characters (zero-width joiners/spaces, bidi overrides)
// removed. Content it cannot read (invalid UTF-8, control characters other than tab/CR/LF,
// more than MaxChunkBytes) is denied. It is a literal-probe hook and makes no claim of
// general prompt-injection immunity.
type LiteralScanner struct {
	probes []string
}

// NewLiteralScanner builds a scanner; an empty probe list or blank probe is an error.
func NewLiteralScanner(probes []string) (*LiteralScanner, error) {
	s := &LiteralScanner{}
	for _, p := range probes {
		n, ok := normalize(p)
		if !ok || strings.TrimSpace(n) == "" {
			return nil, errors.New("contextfw: invalid scanner probe")
		}
		s.probes = append(s.probes, strings.TrimSpace(n))
	}
	if len(s.probes) == 0 {
		return nil, errors.New("contextfw: scanner needs at least one probe")
	}
	return s, nil
}

// Scan implements InjectionScanner.
func (s *LiteralScanner) Scan(chunk ContextChunk) ScanResult {
	if s == nil || len(s.probes) == 0 {
		return ScanResult{Deny: true, Reason: reasonScannerNotConfigured}
	}
	if len(chunk.Content) > MaxChunkBytes {
		return ScanResult{Deny: true, Reason: reasonOversized}
	}
	text, ok := normalize(chunk.Content)
	if !ok {
		return ScanResult{Deny: true, Reason: reasonUnparseable}
	}
	for _, p := range s.probes {
		if strings.Contains(text, p) {
			return ScanResult{Deny: true, Reason: reasonProbe}
		}
	}
	return ScanResult{}
}

// normalize folds case, collapses whitespace and drops format characters. It reports
// false for invalid UTF-8 or a control character other than tab, CR or LF.
func normalize(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || unicode.IsSpace(r):
			space = true
			continue
		case unicode.Is(unicode.Cc, r):
			return "", false
		case unicode.Is(unicode.Cf, r):
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteString(strings.ToLower(string(r)))
	}
	return b.String(), true
}
