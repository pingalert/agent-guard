package hitl

import (
	"github.com/pingalert/agent-guard/internal/shared/secretscan"
	"github.com/prometheus/client_golang/prometheus"
)

// Identity-shape guard. The approval UI shows the
// call's capability and resource type, because they identify the call under review. A value
// the shared secret-scan rules or the credential-key rule flags must therefore never enter an
// approval row: validateCreate rejects it as ErrInvalid before any write, and the error never
// echoes the value. Approvals created before this guard are not rewritten.

var identityRejections = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "hitl_create_identity_rejections_total", Help: "Approval creates rejected for a secret-shaped capability or resource type.",
})

// secretShapedIdentity reports whether v is secret-shaped: any secret-scan finding, or a match
// of the credential-key rule the sanitizer applies to JSON keys.
func secretShapedIdentity(v string) bool {
	return len(secretscan.NewScanner().Scan(v)) > 0 || secretscan.IsCredentialName(v)
}

// rejectSecretShapedIdentity is the validateCreate condition: true when the capability or the
// resource type is secret-shaped (counted, never logged).
func rejectSecretShapedIdentity(capability, resourceType string) bool {
	if secretShapedIdentity(capability) || secretShapedIdentity(resourceType) {
		identityRejections.Inc()
		return true
	}
	return false
}
