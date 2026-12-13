package secretscan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// ruleDigestV1 is the SHA-256 over the ordered (rule name, pattern) pairs, then the
// credential-key regex, maxOutputBytes and maxDepth, joined with "\n". It was computed on
// main 40f2ea70 over internal/exec/toolgw/scanner.go and sanitize.go before the move
// (plan step 1). Any change to a rule, its order, the credential-key regex or
// a limit changes the digest: such a change must bump RulesVersion and this pin together.
const ruleDigestV1 = "9b00275a2edf0394f1327f707304b6f5b949b53112c3db94a8c30d8db14e1008"

func ruleDigest() string {
	parts := make([]string, 0, 2*len(defaultRules)+3)
	for _, r := range defaultRules {
		parts = append(parts, r.name, r.pattern.String())
	}
	parts = append(parts, credentialKey.String(), strconv.Itoa(maxOutputBytes), strconv.Itoa(maxDepth))
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

func TestRulesVersionPinsRuleDigest(t *testing.T) {
	if RulesVersion != "secret-scan.v1" {
		t.Fatalf("RulesVersion = %q, want secret-scan.v1", RulesVersion)
	}
	if got := ruleDigest(); got != ruleDigestV1 {
		t.Fatalf("rule digest = %s, pinned %s for %s: a rule, the credential-key regex or a limit changed; bump RulesVersion and re-pin", got, ruleDigestV1, RulesVersion)
	}
	if len(defaultRules) != 14 {
		t.Fatalf("rule count = %d, want 14", len(defaultRules))
	}
	if ErrUnsafeOutput.Error() != "toolgw: output withheld by sanitizer" || Redacted != "[REDACTED]" {
		t.Fatalf("error text or marker changed: %q %q", ErrUnsafeOutput, Redacted)
	}
}

func TestIsCredentialName(t *testing.T) {
	for _, name := range []string{"authorization", "Cookie", "client_secret", "TOKEN", "password", "passwd", "credential",
		"api_key", "apikey", "api-key", "private_key", "access_key", "session_key", "signing_key", "payments.api_key_live_abc123", "password-hunter2", "vault.token.issue"} {
		if !IsCredentialName(name) {
			t.Errorf("IsCredentialName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "payments.refund.execute", "github.pr.merge", "amount", "customer_id", "issue", "key", "session"} {
		if IsCredentialName(name) {
			t.Errorf("IsCredentialName(%q) = true", name)
		}
	}
}

func TestSanitizeSharedPipeline(t *testing.T) {
	out, n, err := Sanitizer{}.Sanitize(json.RawMessage(`{"password":"x","note":"key AK`+`IAABCDEFGHIJKLMNOP"}`), nil)
	if err != nil || n != 2 || strings.Contains(string(out), "AKIA") {
		t.Fatalf("sanitize = %s %d %v", out, n, err)
	}
	if _, _, err = (Sanitizer{Scanner: NewScanner()}).Sanitize(json.RawMessage(`not json`), nil); !errors.Is(err, ErrUnsafeOutput) {
		t.Fatalf("non-JSON = %v", err)
	}
}
