package policy

import "testing"

// TestPublicReason (F5b): PublicReason is true exactly for the members of the closed policy reason
// allowlist that publicReason would name: never sanitized, input_not_authorization_subset, secret_in_input or a
// reason outside the allowlist. publicReason's own output is unchanged.
func TestPublicReason(t *testing.T) {
	hidden := map[string]bool{"sanitized": true, "input_not_authorization_subset": true, "secret_in_input": true}
	members := 0
	for reason := range allowedReasons {
		want := !hidden[reason]
		if got := PublicReason(reason); got != want {
			t.Errorf("PublicReason(%q) = %v, want %v", reason, got, want)
		}
		if want {
			members++
		}
	}
	if members != len(allowedReasons)-len(hidden) {
		t.Fatalf("%d public members, want every allowlisted reason but the three hidden ones", members)
	}
	for _, reason := range []string{"sanitized", "input_not_authorization_subset", "secret_in_input", "", "made_up", "Risk_High",
		"policy_risk_high", "tenant_mismatch", "risk_high "} {
		if PublicReason(reason) {
			t.Errorf("PublicReason(%q) = true, want false", reason)
		}
	}
	// publicReason is what it was: the first reason when it is public, "permission denied" otherwise.
	for _, tc := range []struct {
		reasons []string
		want    string
	}{
		{nil, "permission denied"},
		{[]string{}, "permission denied"},
		{[]string{"risk_high", "unmatched"}, "risk_high"},
		{[]string{ReasonPromptInjection}, ReasonPromptInjection},
		{[]string{"sanitized"}, "permission denied"},
		{[]string{"input_not_authorization_subset"}, "permission denied"},
		{[]string{"secret_in_input"}, "permission denied"},
		{[]string{"made_up"}, "permission denied"},
		{[]string{"tenant_risk_high"}, "permission denied"},
		{[]string{""}, "permission denied"},
	} {
		if got := publicReason(tc.reasons); got != tc.want {
			t.Errorf("publicReason(%v) = %q, want %q", tc.reasons, got, tc.want)
		}
	}
}
