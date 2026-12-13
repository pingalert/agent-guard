//go:build integration

package toolgw

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/prometheus/client_golang/prometheus"
)

// a signer past its key's not_after refuses to sign, the call answers 503 and writes no
// decision row, and the refusal has an audit row of its own naming the key id and its not_after
// (never key material).
func TestVerdictKeyExpiredWritesItsOwnAuditRow(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	installTestHooks(t)

	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("5c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().UTC().Add(2 * time.Second).Truncate(time.Millisecond)
	ringJSON, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"key_id": signer.KeyID(), "public_key": hex.EncodeToString(signer.PublicKey()), "status": "active", "not_after": notAfter.Format(time.RFC3339Nano)}}})
	ring, err := decisionlog.ParseVerdictKeyring(ringJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err = ring.RequireActive(signer, time.Now()); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: PostgresCapabilities{DB: fx.app}, Policy: platformPolicy(t),
		Recorder: PostgresRecorder{DB: fx.app, Verdicts: signer}, PackEnabled: func(context.Context) bool { return true },
		Registerer: prometheus.NewRegistry(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	deny := func(key string) map[string]any {
		return invocation(envelopeFor(tenantA, "github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW", key), 1, map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}, false)
	}
	// Before not_after: an ordinary signed deny.
	assertErrorV1(t, post(t, gw, deny("f0395-before")), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	time.Sleep(time.Until(notAfter) + 300*time.Millisecond)
	rec := post(t, gw, deny("f0395-after"))
	assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if strings.Contains(rec.Body.String(), signer.KeyID()) {
		t.Fatalf("the 503 names the key: %s", rec.Body.String())
	}
	if n := countOf(t, fx.admin, `SELECT count(*) FROM policy_decisions WHERE tenant_id = $1`, tenantA); n != 1 {
		t.Fatalf("%d decision rows, want 1 (the refused call has none)", n)
	}
	var outcome, keyID, at, payload string
	err = fx.admin.QueryRow(`SELECT outcome, payload_redacted->>'key_id', payload_redacted->>'not_after', payload_redacted::text FROM audit_events
		WHERE tenant_id = $1 AND action = 'agp.tool.verdict_refused'`, tenantA).Scan(&outcome, &keyID, &at, &payload)
	if err != nil {
		t.Fatalf("no refusal audit row: %v", err)
	}
	if outcome != "denied" || keyID != signer.KeyID() || at != notAfter.Format(time.RFC3339Nano) || !strings.Contains(payload, "verdict_key_expired") {
		t.Fatalf("refusal row = %s %s %s %s", outcome, keyID, at, payload)
	}
	if n := countOf(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.invoke'`, tenantA); n != 1 {
		t.Fatalf("%d invoke audit rows, want 1: the refused call's invoke row rolled back", n)
	}
}
