package audit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRedactorStripsTokenPatterns(t *testing.T) {
	in := map[string]any{"headers": map[string]any{"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature", "x-api-key": "secret-value"}, "labels": map[string]any{"note": "token=abc123xyz", "ok": "safe"}}
	out, err := Redact(in)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(out)
	for _, secret := range []string{"eyJhbGci", "secret-value", "abc123xyz"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("credential survived redaction: %s", secret)
		}
	}
	if !strings.Contains(string(data), "safe") {
		t.Fatal("safe label lost")
	}
}

func TestAuditTableRejectsUpdateDelete(t *testing.T) {
	// The companion tagged integration test executes these guards against the app role.
	data, err := os.ReadFile("../../../migrations/0003_audit_events.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, guard := range []string{"FORCE ROW LEVEL SECURITY", "BEFORE UPDATE OR DELETE", "BEFORE TRUNCATE", "GRANT SELECT, INSERT ON audit_events TO tenancy_app"} {
		if !strings.Contains(string(data), guard) {
			t.Fatalf("migration omits %s", guard)
		}
	}
}

func TestAuditSecretScanner(t *testing.T) {
	data, err := os.ReadFile("testdata/redaction-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct {
		Input     map[string]any `json:"input"`
		Forbidden []string       `json:"forbidden"`
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, sample := range corpus {
		out, err := Redact(sample.Input)
		if err != nil {
			t.Fatal(err)
		}
		if err := ScanSecrets(out); err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(out)
		for _, secret := range sample.Forbidden {
			if strings.Contains(string(encoded), secret) {
				t.Fatal("corpus secret survived")
			}
		}
	}
	for _, input := range []string{"Bearer abcdefghijklmnop", "password=hunter2", "ghp_abcdefghijklmnopqrstuvwxyz1234567890", "sk-abcdefghijklmnopqrstuvwxyz1234567890", "sk_live_abcdefghijklmnop"} {
		out, err := Redact(map[string]any{"nested": []any{map[string]any{"value": input}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := ScanSecrets(out); err != nil {
			t.Fatalf("redacted value rejected: %v", err)
		}
		data, _ := json.Marshal(out)
		if strings.Contains(string(data), input) {
			t.Fatal("secret survived")
		}
	}
	if _, err := Redact(map[string]any{"unknown": make(chan int)}); err == nil {
		t.Fatal("unknown value was accepted")
	}
	if _, err := Redact(map[string]any{"token": make(chan int)}); err == nil {
		t.Fatal("unredactable secret value was accepted")
	}
}

func TestHashChainAppend(t *testing.T) {
	e := Event{ID: "01999999-0000-7000-8000-000000000001", TenantID: "01999999-0000-7000-8000-000000000002", OccurredAt: time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC), Actor: "auditor", Action: "audit.read", Resource: "audit", Outcome: "allowed", Payload: json.RawMessage(`{"ok":true}`)}
	a := HashEvent(e, strings.Repeat("0", 64))
	if a == "" || len(a) != 64 || a != HashEvent(e, strings.Repeat("0", 64)) {
		t.Fatal("hash is not deterministic")
	}
	if a == HashEvent(e, strings.Repeat("1", 64)) {
		t.Fatal("previous hash not bound")
	}
	e.Action = "audit.write"
	if a == HashEvent(e, strings.Repeat("0", 64)) {
		t.Fatal("action not bound")
	}
}

// F6: identifiers that merely contain "sk_"/"sk-" followed by 12+ characters are not
// credentials. The sk token must stand alone and carry a key-shaped (12+ alphanumeric) run.
var skFalsePositives = []string{
	"task_sk_identifier_value",
	"task-sk-identifier-value",
	"risk_threshold_exceeded",
	"risk-threshold-exceeded-level",
	"disk_space_identifier_total",
	"task_identifier_value",
	"sk_identifier_value",
}

// Real-shaped keys (synthetic values) that must still be caught.
var skRealShaped = []string{
	"sk_live_abcdefghijklmnop",
	"sk-abcdefghijklmnopqrstuvwxyz1234567890",
	"sk_test_51Hx9aBcDeFgHiJkLmNoPq",
	"sk-proj-AbCdEf123456_ghIJkl-789MNOpqrSTUvwx",
	"sk-ant-api03-AbCdEfGhIjKlMnOp_qrStUv-wxYZ0123456789-AA",
	"SK_LIVE_ABCDEFGHIJKLMNOP",
}

func TestSecretDetectorIgnoresSkIdentifiers(t *testing.T) {
	for _, name := range skFalsePositives {
		if credential.MatchString(name) {
			t.Errorf("%q flagged as a credential", name)
		}
		out, err := Redact(map[string]any{name: "safe", "note": name})
		if err != nil {
			t.Fatal(err)
		}
		obj := out.(map[string]any)
		if obj[name] != "safe" || obj["note"] != name {
			t.Errorf("%q was redacted: %v", name, obj)
		}
		if err := ScanSecrets(map[string]any{name: "safe", "note": name}); err != nil {
			t.Errorf("%q rejected by ScanSecrets: %v", name, err)
		}
	}
}

func TestSecretDetectorCatchesRealShapedSkKeys(t *testing.T) {
	for _, key := range skRealShaped {
		for _, text := range []string{key, "use " + key + " now", "line\n" + key, "(" + key + ")", "key:" + key, "\"" + key + "\""} {
			if !credential.MatchString(text) {
				t.Errorf("%q not detected", text)
			}
			if err := ScanSecrets(map[string]any{"note": text}); err == nil {
				t.Errorf("ScanSecrets accepted %q", text)
			}
			if err := ScanSecrets(map[string]any{text: "[REDACTED]"}); err == nil {
				t.Errorf("ScanSecrets accepted key %q", text)
			}
			out, err := Redact(map[string]any{"note": text})
			if err != nil {
				t.Fatal(err)
			}
			data, _ := json.Marshal(out)
			if strings.Contains(strings.ToLower(string(data)), strings.ToLower(key)) {
				t.Errorf("key survived redaction: %s", data)
			}
			if err := ScanSecrets(out); err != nil {
				t.Errorf("redacted output of %q rejected: %v", text, err)
			}
		}
	}
	// Redaction keeps the delimiter in front of the key.
	got, _ := Redact("use sk_live_abcdefghijklmnop now")
	if got != "use [REDACTED] now" {
		t.Errorf("redacted text = %q", got)
	}
}
