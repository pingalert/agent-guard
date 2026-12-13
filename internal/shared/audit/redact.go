package audit

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var ErrUnsafePayload = errors.New("unsafe audit payload")

var secretKey = regexp.MustCompile(`(?i)(authorization|cookie|secret|token|password|passwd|credential|api[_-]?key|private[_-]?key|client[_-]?secret|tenant[_-]?id)`)

// credential's sk alternative needs a standalone token: "sk_"/"sk-" at the start of the text or
// after a character that cannot join an identifier (capture group 1, kept on redaction), then
// separator-joined alphanumeric segments of which one is a key-shaped run of 12+ characters.
// "task_sk_identifier_value" or "risk_threshold_exceeded" is therefore not a credential.
var credential = regexp.MustCompile(`(?i)(?:bearer\s+[^\s,;]+|(?:token|password|passwd|secret|api[_-]?key|authorization)\s*[:=]\s*[^\s,;]+|(?:ghp_|gho_|github_pat_|AKIA)[A-Za-z0-9_-]{12,}|(^|[^A-Za-z0-9_-])sk[_-](?:[A-Za-z0-9]+[_-])*[A-Za-z0-9]{12,}(?:[_-][A-Za-z0-9]+)*|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`)
var uuidValue = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// Redact accepts JSON-shaped data only; unsupported values are rejected, not stringified.
func Redact(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			if secretKey.MatchString(key) || credential.MatchString(key) || uuidValue.MatchString(key) {
				if _, err := Redact(value); err != nil {
					return nil, err
				}
				out[key] = "[REDACTED]"
				continue
			}
			item, err := Redact(value)
			if err != nil {
				return nil, err
			}
			out[key] = item
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			var err error
			out[i], err = Redact(item)
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	case string:
		return uuidValue.ReplaceAllString(credential.ReplaceAllString(x, "${1}[REDACTED]"), "[REDACTED]"), nil
	case nil, bool, float64, json.Number:
		return v, nil
	default:
		return nil, ErrUnsafePayload
	}
}

func ScanSecrets(v any) error {
	data, err := json.Marshal(v)
	if err != nil || credential.Match(data) || uuidValue.Match(data) {
		return ErrUnsafePayload
	}
	// Reject potentially credential-bearing keys whose values were not redacted.
	if obj, ok := v.(map[string]any); ok {
		for key, value := range obj {
			if (secretKey.MatchString(key) && value != "[REDACTED]") || credential.MatchString(key) {
				return ErrUnsafePayload
			}
			if err := ScanSecrets(value); err != nil {
				return err
			}
		}
	}
	if list, ok := v.([]any); ok {
		for _, value := range list {
			if err := ScanSecrets(value); err != nil {
				return err
			}
		}
	}
	// The raw string is scanned too: JSON escaping can hide the delimiter in front of a key
	// ("\nsk_live_..." encodes as \nsk_live_...).
	if str, ok := v.(string); ok && (strings.Contains(str, "-----BEGIN") || credential.MatchString(str)) {
		return ErrUnsafePayload
	}
	return nil
}
