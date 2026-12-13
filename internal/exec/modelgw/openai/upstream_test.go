package openai

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
)

// TestUpstreamEncoding: the upstream body is the canonical request with the upstream's model, without
// HTML escaping; the recorded answer is reduced to its assistant message (an upstream member outside it
// never passes), its finish reason and its usage; an answer without usage, with another role, an unknown
// finish reason or a malformed tool call is refused without upstream text, and returns the usage it
// reports (the provider was paid). Every message ParseUpstream answers is accepted back as an assistant
// turn of a follow-up request, a refusal included.
func TestUpstreamEncoding(t *testing.T) {
	req, err := DecodeRequest(strings.NewReader(chatBody))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := req.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	body, err := UpstreamBody(canonical, "vendor/gpt-test:2026-11")
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal(body, &sent); err != nil || string(sent["model"]) != `"vendor/gpt-test:2026-11"` || len(sent["messages"]) == 0 || len(sent["tools"]) == 0 {
		t.Fatalf("upstream body %s", body)
	}
	if html, err := UpstreamBody([]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"a<b>&c"}]}`), "m"); err != nil || !bytes.Contains(html, []byte(`"a<b>&c"`)) {
		t.Fatalf("upstream body escapes HTML: %s %v", html, err)
	}
	if _, err := UpstreamBody([]byte(`[1]`), "m"); !errors.Is(err, ErrUpstream) {
		t.Fatalf("a non-object canonical body: %v", err)
	}
	raw, err := os.ReadFile("testdata/upstream-chat-completion.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseUpstream(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out.FinishReason != "tool_calls" || out.Usage.InputTokens != 57 || out.Usage.OutputTokens != 21 || out.Output != "" {
		t.Fatalf("parsed %+v", out)
	}
	if string(out.Message) != `{"role":"assistant","content":null,"tool_calls":[{"id":"call_fixture_1","type":"function","function":{"name":"refund","arguments":"{\"id\":42}"}}]}` {
		t.Fatalf("message %s", out.Message)
	}
	answered := [][]byte{out.Message}
	for want, answer := range map[string]string{
		`{"role":"assistant","content":"a<b>&c"}`:                                  `{"choices":[{"message":{"role":"assistant","content":"a<b>&c"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`,
		`{"role":"assistant","content":null,"refusal":"I cannot help with that."}`: `{"choices":[{"message":{"role":"assistant","content":null,"refusal":"I cannot help with that."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`,
	} {
		got, err := ParseUpstream([]byte(answer))
		if err != nil || string(got.Message) != want || got.Usage.OutputTokens != 2 {
			t.Fatalf("answer %s: %+v %v", answer, got, err)
		}
		answered = append(answered, got.Message)
	}
	for _, msg := range answered {
		if _, err := DecodeRequest(strings.NewReader(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"},` + string(msg) + `]}`)); err != nil {
			t.Fatalf("an answered message is refused as an assistant turn: %s: %v", msg, err)
		}
	}
	paid := modelgw.Usage{InputTokens: 1, OutputTokens: 2}
	for name, bad := range map[string]struct {
		body  string
		usage modelgw.Usage
	}{
		"no usage":     {`{"choices":[{"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}]}`, modelgw.Usage{}},
		"negative":     {`{"choices":[{"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}],"usage":{"prompt_tokens":-1,"completion_tokens":2}}`, modelgw.Usage{}},
		"not json":     {`upstream says FAKE-0123456789abcdef-not-a-provider-key`, modelgw.Usage{}},
		"no choices":   {`{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
		"role":         {`{"choices":[{"message":{"role":"system","content":"x"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
		"empty":        {`{"choices":[{"message":{"role":"assistant"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
		"finish":       {`{"choices":[{"message":{"role":"assistant","content":"x"},"finish_reason":"exploded"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
		"tool call":    {`{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c 1","type":"function","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
		"wrong member": {`{"choices":[{"message":{"role":"assistant","content":7},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`, paid},
	} {
		got, err := ParseUpstream([]byte(bad.body))
		if !errors.Is(err, ErrUpstream) || strings.Contains(err.Error(), "FAKE") || got.Usage != bad.usage || got.Message != nil {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
}

// TestCanonicalIsStable: the canonical encoding does not depend on the caller's spacing or member order,
// and keeps every accepted member.
func TestCanonicalIsStable(t *testing.T) {
	a := `{"model":"gpt-test","temperature":0.5,"messages":[{"role":"user","content":"hi"}],"stop":["x"],"response_format":{"type":"json_object"}}`
	b := "{ \"messages\" : [ { \"content\" : \"hi\" , \"role\" : \"user\" } ] ,\n \"response_format\": {\"type\": \"json_object\"}, \"stop\": [\"x\"], \"temperature\": 0.5, \"model\": \"gpt-test\" }"
	var encoded []string
	for _, body := range []string{a, b} {
		req, err := DecodeRequest(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		c, err := req.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, string(c))
	}
	if encoded[0] != encoded[1] {
		t.Fatalf("canonical differs:\n%s\n%s", encoded[0], encoded[1])
	}
	if want := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"temperature":0.5,"stop":["x"],"response_format":{"type":"json_object"}}`; encoded[0] != want {
		t.Fatalf("canonical %s", encoded[0])
	}
}
