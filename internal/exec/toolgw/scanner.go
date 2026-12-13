package toolgw

import "github.com/pingalert/agent-guard/internal/shared/secretscan"

// The SecretScanner rule set moved to internal/shared/secretscan so the
// control plane can apply the same rules without importing internal/exec. These names are
// aliases, not copies: there is one rule set.

// SecretScanner detects credential-shaped text in model-visible output.
type SecretScanner = secretscan.Scanner

// Finding is one detected credential (offsets only, never the matched text).
type Finding = secretscan.Finding

// Redacted replaces every finding and every exact SecretProvider value.
const Redacted = secretscan.Redacted

// NewSecretScanner returns the default rule set.
func NewSecretScanner() *SecretScanner { return secretscan.NewScanner() }
