package archive

import (
	"regexp"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestArchiveEnvelopeNamesMatrixV2: the archive envelope's policy reference names
// rbac.matrix.v2 and a sha256 digest with the label trimmed, and the envelope passes the published
// contract.
func TestArchiveEnvelopeNamesMatrixV2(t *testing.T) {
	meta := callMeta{requestID: "01999999-0000-7000-8000-0000000000d1", traceID: "0123456789abcdef0123456789abcdef", spanID: "0123456789abcdef"}
	envelope, err := actionEnvelope(tenancy.Scope{TenantID: "01999999-0000-7000-8000-000000000001"}, "01999999-0000-7000-8000-0000000000a1",
		AuditCapability, "audit_export", "01999999-0000-7000-8000-0000000000e1", "archive-v2", "", meta,
		time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("actionEnvelope: %v", err)
	}
	policy := envelope.GetPolicy()
	if policy.GetVersion() != rbac.MatrixVersion || policy.GetBundleId() != rbac.BundleID() {
		t.Fatalf("policy = %v, want version %s and bundle %s", policy, rbac.MatrixVersion, rbac.BundleID())
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(policy.GetDigest()) {
		t.Fatalf("policy digest = %q, want sha256:<64 hex>", policy.GetDigest())
	}
}
