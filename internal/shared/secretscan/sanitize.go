package secretscan

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

// Sanitization turns an untrusted executor result into the model-visible response:
//
//  1. the output must be one JSON document within maxOutputBytes, else it is withheld;
//  2. values under credential-named keys become Redacted;
//  3. every exact SecretProvider value resolved for the call (and its base64/hex forms)
//     is replaced, even when it matches no scanner rule;
//  4. every SecretScanner finding in keys and string values is replaced;
//  5. the re-serialized result is scanned again; any residual finding withholds it.

const maxOutputBytes = 1 << 20

// ErrUnsafeOutput withholds a result that could not be proven secret-free.
var ErrUnsafeOutput = errors.New("toolgw: output withheld by sanitizer")

var credentialKey = regexp.MustCompile(`(?i)(authorization|cookie|secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|access[_-]?key|session[_-]?key|signing[_-]?key)`)

// IsCredentialName reports whether s matches the credential-key rule the sanitizer applies to
// JSON object keys (authorization, cookie, secret, token, password, passwd, credential,
// api_key/apikey, private_key, access_key, session_key, signing_key; case-insensitive).
func IsCredentialName(s string) bool { return credentialKey.MatchString(s) }

// Sanitizer applies the steps above with one scanner.
type Sanitizer struct {
	Scanner *Scanner
}

// Sanitize returns the model-visible JSON and the number of redactions it made.
func (s Sanitizer) Sanitize(output json.RawMessage, sensitive [][]byte) (json.RawMessage, int, error) {
	scanner := s.Scanner
	if scanner == nil {
		scanner = NewScanner()
	}
	if len(output) == 0 || len(output) > maxOutputBytes {
		return nil, 0, ErrUnsafeOutput
	}
	dec := json.NewDecoder(bytes.NewReader(output))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, 0, ErrUnsafeOutput
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, 0, ErrUnsafeOutput
	}
	w := walker{scanner: scanner, exact: exactForms(sensitive)}
	clean, err := w.value(doc, 0)
	if err != nil {
		return nil, 0, err
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return nil, 0, ErrUnsafeOutput
	}
	if len(scanner.Scan(string(raw))) > 0 || w.containsExact(string(raw)) {
		return nil, 0, ErrUnsafeOutput
	}
	return raw, w.count, nil
}

// exactForms expands each resolved secret into the encodings an executor could echo.
func exactForms(values [][]byte) []string {
	var forms []string
	for _, value := range values {
		if len(value) < 4 {
			// Too short to scrub without destroying unrelated text; SecretProvider
			// material this short is rejected upstream by operators, and the scanner
			// still applies.
			continue
		}
		for _, form := range []string{
			string(value),
			base64.StdEncoding.EncodeToString(value),
			base64.RawStdEncoding.EncodeToString(value),
			base64.URLEncoding.EncodeToString(value),
			base64.RawURLEncoding.EncodeToString(value),
			hex.EncodeToString(value),
			strings.ToUpper(hex.EncodeToString(value)),
		} {
			forms = append(forms, form)
		}
	}
	return forms
}

type walker struct {
	scanner *Scanner
	exact   []string
	count   int
}

const maxDepth = 64

func (w *walker) value(v any, depth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrUnsafeOutput
	}
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			cleanKey := w.text(key)
			if credentialKey.MatchString(key) {
				out[cleanKey] = Redacted
				w.count++
				continue
			}
			item, err := w.value(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[cleanKey] = item
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			item, err := w.value(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = item
		}
		return out, nil
	case string:
		return w.text(typed), nil
	case nil, bool, json.Number:
		return typed, nil
	default:
		return nil, ErrUnsafeOutput
	}
}

func (w *walker) text(s string) string {
	for _, form := range w.exact {
		if strings.Contains(s, form) {
			s = strings.ReplaceAll(s, form, Redacted)
			w.count++
		}
	}
	clean, n := w.scanner.Redact(s)
	w.count += n
	return clean
}

func (w *walker) containsExact(s string) bool {
	for _, form := range w.exact {
		if strings.Contains(s, form) {
			return true
		}
	}
	return false
}
