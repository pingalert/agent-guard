package hitl

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// createInputWith is validCreate with the envelope capability and resource type replaced.
func createInputWith(t *testing.T, capability, resourceType string) CreateInput {
	t.Helper()
	body := validCreate(t)
	env := body["invocation"].(map[string]any)["envelope"].(map[string]any)
	env["capability"] = capability
	env["resource"].(map[string]any)["type"] = resourceType
	var in CreateInput
	if err := json.Unmarshal([]byte(encode(t, body)), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

// TestCreateRejectsSecretShapedIdentity: a capability or resource
// type the shared scanner or the credential-key rule flags is 400 ErrInvalid at validation,
// before any write, and the error never echoes the value.
func TestCreateRejectsSecretShapedIdentity(t *testing.T) {
	scope := tenancy.Scope{TenantID: unitTenant}
	actor := Actor{PrincipalID: unitRequester}
	rejected := []struct{ capability, resourceType string }{
		{"payments.api_key_live_abc123", "refund"},         // credential word
		{"vault.token.issue", "refund"},                    // credential word
		{"payments.refund.execute", "password-hunter2"},    // credential word in resource type
		{"payments.sk_" + "live_abcdefghijklmn", "refund"}, // scanner rule (stripe_key), no credential word
		{"payments.refund.execute", "akia.secretive.type"}, // credential word in resource type
		{"payments.AK" + "IAABCDEFGHIJKLMNOP", "refund"},   // AKIA-shaped segment
	}
	for _, tc := range rejected {
		_, err := validateCreate(createInputWith(t, tc.capability, tc.resourceType), scope, actor)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s / %s = %v, want ErrInvalid", tc.capability, tc.resourceType, err)
		}
		if strings.Contains(err.Error(), tc.capability) || strings.Contains(err.Error(), tc.resourceType) || strings.Contains(publicMessage(err), "hunter2") {
			t.Fatalf("error echoes the value: %v", err)
		}
	}
	// The guard is what rejects these: they pass every pre-existing pattern check.
	for _, v := range []string{"payments.api_key_live_abc123", "vault.token.issue", "payments.sk_" + "live_abcdefghijklmn"} {
		if !capabilityName.MatchString(v) || !secretShapedIdentity(v) {
			t.Fatalf("%q: pattern %v guard %v", v, capabilityName.MatchString(v), secretShapedIdentity(v))
		}
	}
	if !resourceType.MatchString("password-hunter2") || !secretShapedIdentity("password-hunter2") {
		t.Fatal("password-hunter2 must pass the pattern and fail the guard")
	}
	for _, tc := range []struct{ capability, resourceType string }{{"payments.refund.execute", "refund"}, {"github.pr.merge", "pull_request"}} {
		if _, err := validateCreate(createInputWith(t, tc.capability, tc.resourceType), scope, actor); err != nil {
			t.Fatalf("%s / %s rejected: %v", tc.capability, tc.resourceType, err)
		}
	}
}
