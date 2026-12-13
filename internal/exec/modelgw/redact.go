package modelgw

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// Redacted replaces any sensitive value in gateway log output.
const Redacted = "[REDACTED]"

// sensitiveKeys are attribute names whose values are always replaced,
// whatever they contain. Prompt text, completions and credentials are never
// logged by the gateway; this guards callers of Gateway.Logger() too.
var sensitiveKeys = map[string]bool{
	"prompt": true, "prompt_text": true, "input": true, "messages": true, "output": true, "completion": true,
	"api_key": true, "apikey": true, "provider_key": true, "authorization": true, "secret": true,
	"password": true, "token": true, "access_token": true, "credential": true, "credentials": true,
}

type sensitiveKey struct{}

// minLineScrub is the shortest prompt line scrubbed on its own, so an
// upstream that echoes only part of a multi-line prompt is still caught
// without replacing trivially short fragments.
const minLineScrub = 8

// WithSensitive registers values (resolved provider keys, prompt bodies)
// that the redacting handler scrubs from every message and attribute of any
// record logged with this context, wherever they appear (for example inside
// a provider error that echoes the request).
func WithSensitive(ctx context.Context, values ...[]byte) context.Context {
	existing, _ := ctx.Value(sensitiveKey{}).([]string)
	next := append([]string(nil), existing...)
	for _, v := range values {
		v = bytes.TrimSpace(v)
		if len(v) == 0 {
			continue
		}
		next = append(next, string(v))
		for _, line := range bytes.Split(v, []byte("\n")) {
			if line = bytes.TrimSpace(line); len(line) >= minLineScrub && len(line) != len(v) {
				next = append(next, string(line))
			}
		}
	}
	return context.WithValue(ctx, sensitiveKey{}, next)
}

// RedactingHandler wraps any slog.Handler (the real output path) and removes
// credentials and prompts before the inner handler formats the record.
type RedactingHandler struct {
	inner slog.Handler
}

// NewRedactingHandler wraps inner. Wrapping twice is harmless.
func NewRedactingHandler(inner slog.Handler) *RedactingHandler {
	if r, ok := inner.(*RedactingHandler); ok {
		return r
	}
	return &RedactingHandler{inner: inner}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, record slog.Record) error {
	values, _ := ctx.Value(sensitiveKey{}).([]string)
	out := slog.NewRecord(record.Time, record.Level, scrub(record.Message, values), record.PC)
	record.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttr(a, values))
		return true
	})
	return h.inner.Handle(ctx, out)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = redactAttr(a, nil)
	}
	return &RedactingHandler{inner: h.inner.WithAttrs(redacted)}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr, values []string) slog.Attr {
	if sensitiveKeys[strings.ToLower(a.Key)] {
		return slog.String(a.Key, Redacted)
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindGroup:
		group := v.Group()
		redacted := make([]any, len(group))
		for i, g := range group {
			redacted[i] = redactAttr(g, values)
		}
		return slog.Group(a.Key, redacted...)
	case slog.KindString:
		return slog.String(a.Key, scrub(v.String(), values))
	case slog.KindAny:
		// Errors, byte slices, structs and maps are rendered to text so an
		// embedded prompt or key cannot slip through a custom formatter.
		var text string
		switch x := v.Any().(type) {
		case error:
			text = x.Error()
		case []byte:
			text = string(x)
		default:
			text = fmt.Sprintf("%+v", x)
		}
		if scrubbed := scrub(text, values); scrubbed != text {
			return slog.String(a.Key, scrubbed)
		}
		if _, isErr := v.Any().(error); isErr {
			return slog.String(a.Key, text)
		}
		if _, isBytes := v.Any().([]byte); isBytes {
			return slog.String(a.Key, text)
		}
		return slog.Attr{Key: a.Key, Value: v}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}

// scrub replaces every registered sensitive value, longest first so a
// prompt is removed whole before any of its lines. Values are also matched
// in their Go-quoted form (%q), which is how errors commonly embed them.
func scrub(text string, values []string) string {
	if len(values) == 0 || text == "" {
		return text
	}
	ordered := append([]string(nil), values...)
	for i := 1; i < len(ordered); i++ {
		for j := i; j > 0 && len(ordered[j]) > len(ordered[j-1]); j-- {
			ordered[j], ordered[j-1] = ordered[j-1], ordered[j]
		}
	}
	for _, v := range ordered {
		quoted := fmt.Sprintf("%q", v)
		text = strings.ReplaceAll(text, quoted, Redacted)
		text = strings.ReplaceAll(text, quoted[1:len(quoted)-1], Redacted)
		text = strings.ReplaceAll(text, v, Redacted)
	}
	return text
}
