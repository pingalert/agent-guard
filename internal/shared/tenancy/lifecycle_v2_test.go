package tenancy

import (
	"regexp"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestLifecycleEnvelopeNamesMatrixV2: the lifecycle envelope's policy reference
// names rbac.matrix.v2 and a sha256 digest with the label trimmed, and the envelope passes the
// published contract.
func TestLifecycleEnvelopeNamesMatrixV2(t *testing.T) {
	l := NewLifecycle(nil, nil, nil)
	actor := LifecycleActor{PrincipalID: "01999999-0000-7000-8000-0000000000a1", Role: "admin", RequestID: "01999999-0000-7000-8000-0000000000d1",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "lifecycle-v2"}
	envelope, err := l.envelope(Scope{TenantID: "01999999-0000-7000-8000-000000000001"}, actor, "tenant.read", "01999999-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}
	policy := envelope.GetPolicy()
	if policy.GetVersion() != rbac.MatrixVersion || policy.GetBundleId() != rbac.BundleID() {
		t.Fatalf("policy = %v, want version %s and bundle %s", policy, rbac.MatrixVersion, rbac.BundleID())
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(policy.GetDigest()) {
		t.Fatalf("policy digest = %q, want sha256:<64 hex>", policy.GetDigest())
	}
}
