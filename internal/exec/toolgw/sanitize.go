package toolgw

import "github.com/pingalert/agent-guard/internal/shared/secretscan"

// Sanitization (one JSON document within 1 MiB, credential-named keys redacted, exact
// SecretProvider values and every scanner finding replaced, residual scan) moved to
// internal/shared/secretscan unchanged; these names are aliases.

// ErrUnsafeOutput withholds a result that could not be proven secret-free.
var ErrUnsafeOutput = secretscan.ErrUnsafeOutput

// Sanitizer applies the sanitization steps with one scanner.
type Sanitizer = secretscan.Sanitizer
