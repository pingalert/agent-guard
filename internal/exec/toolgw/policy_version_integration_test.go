//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/prometheus/client_golang/prometheus"
)

// integration: a tenant's signed policy version through the gateway's HTTP path on
// PostgreSQL 18.6 with the real migrations (policy_versions with forced RLS and its guard
// trigger, the tool registry, the audit chain and policy_decisions). The gateway reads as the
// RLS-bound application role.
//
// How the rows are written. policy_versions accepts an insert only for an approved
// policy_change change request and a proposed draft (the trigger of governance 0019), which
// only the Policy Studio produces, and internal/exec may not import it. So a row here is built
// exactly as the studio's publisher builds it (publishedRow) and inserted by the test's
// superuser with that trigger and the foreign keys switched off for the transaction
// (session_replication_role = replica); the table's CHECK constraints still apply. The
// alterations (a changed column, a copied row, a removed row) are made the same way, because
// no application role can make them at all. cmd/tool-gw's integration test publishes through
// the studio itself.

func newTenantID(t testing.TB) string {
	t.Helper()
	id, err := types.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// asSuperuser runs fn in one transaction of the superuser with triggers and foreign keys off.
func asSuperuser(t testing.TB, db *sql.DB, fn func(tx *sql.Tx)) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	fn(tx)
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// storeVersion inserts row for tenant with the columns the publisher writes.
func storeVersion(t testing.TB, db *sql.DB, tenant string, row PolicyVersionRow) {
	t.Helper()
	asSuperuser(t, db, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest,
			signing_key_id, signature, change_request_id, draft_id, source_version, published_at, published_by, approved_by)
			VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11,NULL,$12,$13,$14)`, tenant, row.Version, row.TemplateID, row.TemplateDigest, string(row.Overlay),
			row.OverlayDigest, row.ContentDigest, row.SigningKeyID, row.Signature, newTenantID(t), newTenantID(t), row.PublishedAt, newTenantID(t), newTenantID(t)); err != nil {
			t.Fatalf("insert version %d: %v", row.Version, err)
		}
	})
}

// alterVersion changes stored versions of a tenant with one statement ($1 is the tenant).
func alterVersion(t testing.TB, db *sql.DB, tenant, statement string, args ...any) {
	t.Helper()
	asSuperuser(t, db, func(tx *sql.Tx) {
		result, err := tx.Exec(statement, append([]any{tenant}, args...)...)
		if err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		if n, _ := result.RowsAffected(); n == 0 {
			t.Fatalf("%s changed nothing", statement)
		}
	})
}

type versionDecision struct {
	Outcome, Stage, Reason, Reasons, Capability, Bundle, AuditBundle, AuditReason string
}

// versionDecisions reads a tenant's decision rows in chain order with the label and reason of
// the audit row each points at.
func versionDecisions(t testing.TB, db *sql.DB, tenant string) []versionDecision {
	t.Helper()
	rows, err := db.Query(`SELECT d.outcome, d.stage, d.reason, array_to_string(d.reasons, ','), d.capability, d.policy_bundle, e.policy_bundle,
		e.payload_redacted->>'reason'
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id
		WHERE d.tenant_id = $1 ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []versionDecision
	for rows.Next() {
		var d versionDecision
		if err = rows.Scan(&d.Outcome, &d.Stage, &d.Reason, &d.Reasons, &d.Capability, &d.Bundle, &d.AuditBundle, &d.AuditReason); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

var versionTools = []toolFixture{
	{Name: "dataset.read", Description: "Read a dataset", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
	{Name: "acme.widget.list", Description: "List widgets", JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}},
}

// versionWorld is one PostgreSQL, one tenant policy with an injected clock, and a gateway per
// tenant (a user of that tenant calling, agp.identity off).
type versionWorld struct {
	db       *pgFixture
	keys     policySigning
	clock    *stepClock
	logs     *bytes.Buffer
	registry *prometheus.Registry
	policy   *TenantPolicy
	executor *listenerExecutor
	n        int
}

func newVersionWorld(t *testing.T) *versionWorld {
	t.Helper()
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	w := &versionWorld{db: startPostgres(t), keys: newPolicySigning(t), clock: newStepClock(), logs: &bytes.Buffer{}, registry: prometheus.NewRegistry()}
	w.executor = &listenerExecutor{url: newSideEffectListener(t).server.URL}
	if err := RegisterExecutor(w.executor); err != nil {
		t.Fatal(err)
	}
	var err error
	if w.policy, err = NewTenantPolicy(TenantPolicyOptions{Verifier: w.keys.verifier, Source: PostgresPolicyVersions{DB: w.db.app}, Now: w.clock.Now,
		Logger: slog.New(slog.NewJSONHandler(w.logs, nil)), Registerer: w.registry}); err != nil {
		t.Fatal(err)
	}
	return w
}

// tenant makes a tenant with the two tools registered.
func (w *versionWorld) tenant(t *testing.T) string {
	t.Helper()
	tenant := newTenantID(t)
	seedTools(t, w.db.app, tenant, versionTools)
	return tenant
}

func (w *versionWorld) gateway(t *testing.T, tenant string, tenantPolicy *TenantPolicy) http.Handler {
	t.Helper()
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenant, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: PostgresCapabilities{DB: w.db.app}, Policy: platformPolicy(t), Recorder: PostgresRecorder{DB: w.db.app},
		PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger(), TenantPolicy: tenantPolicy})
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

// call sends one live call of capability by the tenant's user through the gateway.
func (w *versionWorld) call(t *testing.T, handler http.Handler, tenant, capability string) *httptest.ResponseRecorder {
	t.Helper()
	w.n++
	env := envelopeDoc(capability, "staging", "RISK_LEVEL_V1_LOW")
	env["tenant_id"], env["idempotency_key"] = tenant, fmt.Sprintf("d16b2-version-%d", w.n)
	return post(t, handler, invocation(env, 1, readArgs, false))
}

func (w *versionWorld) publish(t *testing.T, tenant string, number int, overlay string) PolicyVersionRow {
	t.Helper()
	row := publishedRow(t, w.keys.signer, tenant, number, overlay)
	storeVersion(t, w.db.admin, tenant, row)
	return row
}

func (w *versionWorld) lastLog(t *testing.T) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(w.logs.String()), "\n")
	var out map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &out); err != nil {
		t.Fatalf("log line %q: %v", lines[len(lines)-1], err)
	}
	return out
}

// TestTenantPolicyVersionThroughTheGateway: no version is the platform default under today's
// label; a published version is enforced and labelled on the audit row, the execute row and
// the decision row; a second version is picked up after the cache time and not before; the
// read is the tenant's own under RLS as the application role.
func TestTenantPolicyVersionThroughTheGateway(t *testing.T) {
	w := newVersionWorld(t)
	defaultLabel := bundleLabel(platformPolicy(t))
	tenant, other := w.tenant(t), w.tenant(t)
	handler, otherHandler := w.gateway(t, tenant, w.policy), w.gateway(t, other, w.policy)

	// No version: the platform default allows a user's low-risk dataset.read and nothing else.
	if rec := w.call(t, handler, tenant, "dataset.read"); rec.Code != 200 {
		t.Fatalf("default read = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, w.call(t, handler, tenant, "acme.widget.list"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// Version 1 of this tenant allows the widget list only. The other tenant has no version.
	v1 := w.publish(t, tenant, 1, overlayOf([]string{"acme.widget.list"}))
	// Not before the cache time: the default still decides.
	w.clock.advance(MaxPolicyVersionCacheTTL - time.Millisecond)
	if rec := w.call(t, handler, tenant, "dataset.read"); rec.Code != 200 {
		t.Fatalf("read before the cache time = %d %s", rec.Code, rec.Body.String())
	}
	w.clock.advance(time.Millisecond)
	if rec := w.call(t, handler, tenant, "acme.widget.list"); rec.Code != 200 {
		t.Fatalf("list under version 1 = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, w.call(t, handler, tenant, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// A deny before the first gate is no policy's decision.
	assertErrorV1(t, w.call(t, handler, tenant, "nope.tool"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// Version 2 allows both. It is enforced after the cache time and not before.
	v2 := w.publish(t, tenant, 2, overlayOf([]string{"acme.widget.list", "dataset.read"}))
	w.clock.advance(MaxPolicyVersionCacheTTL - time.Millisecond)
	assertErrorV1(t, w.call(t, handler, tenant, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	w.clock.advance(time.Millisecond)
	if rec := w.call(t, handler, tenant, "dataset.read"); rec.Code != 200 {
		t.Fatalf("read under version 2 = %d %s", rec.Code, rec.Body.String())
	}

	// The other tenant is still decided by the default: this tenant's version is not its own.
	if rec := w.call(t, otherHandler, other, "dataset.read"); rec.Code != 200 {
		t.Fatalf("other tenant's read = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, w.call(t, otherHandler, other, "acme.widget.list"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	label1, label2 := "tool-access-v1@"+v1.ContentDigest, "tool-access-v2@"+v2.ContentDigest
	row := func(outcome, stage, reason, reasons, capability, bundle string) versionDecision {
		return versionDecision{Outcome: outcome, Stage: stage, Reason: reason, Reasons: reasons, Capability: capability, Bundle: bundle, AuditBundle: bundle, AuditReason: reason}
	}
	want := []versionDecision{
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", defaultLabel),
		row("denied", "policy", "policy_unmatched", "unmatched", "acme.widget.list", defaultLabel),
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", defaultLabel),
		row("allowed", "policy", "policy_allow", "capability_allowed", "acme.widget.list", label1),
		row("denied", "policy", "policy_unmatched", "unmatched", "dataset.read", label1),
		row("denied", "capability", "no_capability", "no_capability", "nope.tool", defaultLabel),
		row("denied", "policy", "policy_unmatched", "unmatched", "dataset.read", label1),
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", label2),
	}
	if got := versionDecisions(t, w.db.admin, tenant); !reflect.DeepEqual(got, want) {
		t.Fatalf("decision rows\n got %+v\nwant %+v", got, want)
	}
	wantOther := []versionDecision{
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", defaultLabel),
		row("denied", "policy", "policy_unmatched", "unmatched", "acme.widget.list", defaultLabel),
	}
	if got := versionDecisions(t, w.db.admin, other); !reflect.DeepEqual(got, wantOther) {
		t.Fatalf("other tenant's decision rows\n got %+v\nwant %+v", got, wantOther)
	}
	// The execute row of a call names the version that decided it too.
	var executeLabels []string
	rows, err := w.db.admin.Query(`SELECT policy_bundle FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.execute' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var label string
		if err = rows.Scan(&label); err != nil {
			t.Fatal(err)
		}
		executeLabels = append(executeLabels, label)
	}
	rows.Close()
	if want := []string{defaultLabel, defaultLabel, label1, label2}; !reflect.DeepEqual(executeLabels, want) {
		t.Fatalf("execute row labels = %v, want %v", executeLabels, want)
	}

	// The audit payload's key set is what it was, and the chain links.
	payloads, err := w.db.admin.Query(`SELECT action, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.tool.%' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer payloads.Close()
	for payloads.Next() {
		var action, raw string
		if err = payloads.Scan(&action, &raw); err != nil {
			t.Fatal(err)
		}
		payload := map[string]string{}
		if err = json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatalf("%s payload is not an object of strings: %s", action, raw)
		}
		var keys []string
		for key := range payload {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		wantKeys := "capability dry_run envelope_sha256 environment idempotency_key_sha256 reason tool_version"
		if action == "agp.tool.execute" {
			wantKeys = "capability dry_run envelope_sha256 environment idempotency_key_sha256 output_classification output_injection_score output_labels output_sha256 reason tool_version"
		}
		if strings.Join(keys, " ") != wantKeys {
			t.Errorf("%s payload keys = %v, want %s", action, keys, wantKeys)
		}
	}
	if broken := countOf(t, w.db.admin, `SELECT count(*) FROM (SELECT previous_hash, lag(event_hash) OVER (ORDER BY sequence) AS head FROM audit_events
		WHERE tenant_id = $1) chain WHERE head IS NOT NULL AND previous_hash <> head`, tenant); broken != 0 {
		t.Fatalf("%d audit rows do not chain to their predecessor", broken)
	}
}

// TestTenantPolicyVersionRefusals: every row that is not exactly what the signer published for
// this tenant, for code this binary ships, denies the tenant's calls at the policy stage with
// its reason, executes nothing, and never hands the call to the platform default (the call
// used is one the default would allow).
func TestTenantPolicyVersionRefusals(t *testing.T) {
	w := newVersionWorld(t)
	allowsRead := overlayOf([]string{"dataset.read"})
	otherKeys := newPolicySigning(t)
	tpl, err := policytemplates.Get(policyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	laterDigest := policyversion.SourceDigest([]byte(tpl.Source + "\n# changed in a later release\n"))
	otherDigest, err := policyversion.OverlayDigest([]byte(overlayOf([]string{"acme.widget.list"})))
	if err != nil {
		t.Fatal(err)
	}
	donor := w.tenant(t)
	donorRow := w.publish(t, donor, 1, allowsRead)

	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, tenant string)
		reason string
		check  string
	}{
		{name: "overlay tampered", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET overlay = jsonb_set(overlay, '{deny_capabilities}', '["acme.widget.list"]') WHERE tenant_id = $1`)
		}, reason: reasonPolicyVersionInvalid, check: checkOverlayDigest},
		{name: "overlay widened and both digests recomputed", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, overlayOf([]string{"acme.widget.list"}))
			wider := publishedRow(t, otherKeys.signer, tenant, 1, overlayOf([]string{"acme.widget.list", "dataset.read"}))
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET overlay = $2::jsonb, overlay_digest = $3, content_digest = $4 WHERE tenant_id = $1`,
				string(wider.Overlay), wider.OverlayDigest, wider.ContentDigest)
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "signature tampered", setup: func(t *testing.T, tenant string) {
			row := w.publish(t, tenant, 1, allowsRead)
			flipped := []byte(row.Signature)
			if flipped[24] == 'A' {
				flipped[24] = 'B'
			} else {
				flipped[24] = 'A'
			}
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET signature = $2 WHERE tenant_id = $1`, string(flipped))
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "signed field: version", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET version = 2 WHERE tenant_id = $1`)
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "signed field: template id", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET template_id = 'tool-access-two' WHERE tenant_id = $1`)
		}, reason: reasonPolicyVersionInvalid, check: checkContentDigest},
		{name: "signed field: template digest", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET template_digest = $2 WHERE tenant_id = $1`, laterDigest)
		}, reason: reasonPolicyVersionInvalid, check: checkContentDigest},
		{name: "signed field: template digest, content digest recomputed", setup: func(t *testing.T, tenant string) {
			row := w.publish(t, tenant, 1, allowsRead)
			content, err := policyversion.ContentDigest(row.TemplateID, laterDigest, row.OverlayDigest)
			if err != nil {
				t.Fatal(err)
			}
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET template_digest = $2, content_digest = $3 WHERE tenant_id = $1`, laterDigest, content)
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "signed field: overlay digest", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET overlay_digest = $2 WHERE tenant_id = $1`, otherDigest)
		}, reason: reasonPolicyVersionInvalid, check: checkOverlayDigest},
		{name: "signed field: published at", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET published_at = published_at + interval '1 microsecond' WHERE tenant_id = $1`)
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "content digest tampered", setup: func(t *testing.T, tenant string) {
			w.publish(t, tenant, 1, allowsRead)
			alterVersion(t, w.db.admin, tenant, `UPDATE policy_versions SET content_digest = $2 WHERE tenant_id = $1`, otherDigest)
		}, reason: reasonPolicyVersionInvalid, check: checkContentDigest},
		{name: "a row copied from another tenant", setup: func(t *testing.T, tenant string) {
			// The donor's row, column for column, under this tenant: the signed tenant is the donor.
			asSuperuser(t, w.db.admin, func(tx *sql.Tx) {
				if _, err := tx.Exec(`INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest, content_digest,
					signing_key_id, signature, change_request_id, draft_id, source_version, published_at, published_by, approved_by)
					SELECT $2::uuid, version, template_id, template_digest, overlay, overlay_digest, content_digest, signing_key_id, signature,
					change_request_id, draft_id, source_version, published_at, published_by, approved_by FROM policy_versions WHERE tenant_id = $1::uuid`, donor, tenant); err != nil {
					t.Fatal(err)
				}
			})
			if donorRow.Version != 1 {
				t.Fatal("fixture")
			}
		}, reason: reasonPolicyVersionInvalid, check: checkSignature},
		{name: "unknown key", setup: func(t *testing.T, tenant string) {
			storeVersion(t, w.db.admin, tenant, publishedRow(t, otherKeys.signer, tenant, 1, allowsRead))
		}, reason: reasonPolicyVersionInvalid, check: checkSigningKey},
		{name: "template digest that is not the embedded one", setup: func(t *testing.T, tenant string) {
			row := publishedRow(t, w.keys.signer, tenant, 1, allowsRead)
			row.TemplateDigest = laterDigest
			storeVersion(t, w.db.admin, tenant, signRow(t, w.keys.signer, tenant, row))
		}, reason: reasonPolicyTemplateUnavailable, check: checkTemplateDigest},
		{name: "template id this binary does not ship", setup: func(t *testing.T, tenant string) {
			row := publishedRow(t, w.keys.signer, tenant, 1, allowsRead)
			row.TemplateID = "tool-access-two"
			storeVersion(t, w.db.admin, tenant, signRow(t, w.keys.signer, tenant, row))
		}, reason: reasonPolicyTemplateUnavailable, check: checkTemplateID},
		{name: "overlay the schema refuses", setup: func(t *testing.T, tenant string) {
			row := publishedRow(t, w.keys.signer, tenant, 1, allowsRead)
			row.Overlay = []byte(`{"capabilities":[{"capability":"dataset.read","principal_types":["user"],"max_risk":"high"}],"allow_everything":true}`)
			storeVersion(t, w.db.admin, tenant, signRow(t, w.keys.signer, tenant, row))
		}, reason: reasonPolicyVersionInvalid, check: checkOverlaySchema},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := w.tenant(t)
			handler := w.gateway(t, tenant, w.policy)
			tc.setup(t, tenant)
			executed := w.executor.calls.Load()
			assertErrorV1(t, w.call(t, handler, tenant, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			assertErrorV1(t, w.call(t, handler, tenant, "acme.widget.list"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			refused := func(capability string) versionDecision {
				return versionDecision{Outcome: "denied", Stage: "policy", Reason: tc.reason, Reasons: tc.reason, Capability: capability,
					Bundle: UnverifiedPolicyLabel, AuditBundle: UnverifiedPolicyLabel, AuditReason: tc.reason}
			}
			if got, want := versionDecisions(t, w.db.admin, tenant), []versionDecision{refused("dataset.read"), refused("acme.widget.list")}; !reflect.DeepEqual(got, want) {
				t.Fatalf("decision rows\n got %+v\nwant %+v", got, want)
			}
			if w.executor.calls.Load() != executed {
				t.Fatal("a refused call executed")
			}
			if line := w.lastLog(t); line["msg"] != "toolgw."+tc.reason || line["check"] != tc.check {
				t.Fatalf("log line = %v, want %s at check %s", line, tc.reason, tc.check)
			}
		})
	}
	// Nothing of a tenant, an overlay, a key or a signature was logged.
	for _, leaked := range []string{donor, donorRow.Signature, donorRow.SigningKeyID, otherKeys.signer.KeyID(), "dataset.read", "capabilities", "allow_everything"} {
		if strings.Contains(w.logs.String(), leaked) {
			t.Fatalf("the log carries %q", leaked)
		}
	}
	// The donor's own row is what the signer published for it: enforced.
	if rec := w.call(t, w.gateway(t, donor, w.policy), donor, "dataset.read"); rec.Code != 200 {
		t.Fatalf("donor's read = %d %s", rec.Code, rec.Body.String())
	}
}

// TestTenantPolicyVersionRewound: a table rewound below a version this gateway verified, to an
// earlier valid version or to nothing, is refused with its own reason; the version is accepted
// again when it is back.
func TestTenantPolicyVersionRewound(t *testing.T) {
	w := newVersionWorld(t)
	tenant := w.tenant(t)
	handler := w.gateway(t, tenant, w.policy)
	w.publish(t, tenant, 1, overlayOf([]string{"dataset.read"}))
	v2 := w.publish(t, tenant, 2, overlayOf([]string{"dataset.read", "acme.widget.list"}))
	if rec := w.call(t, handler, tenant, "acme.widget.list"); rec.Code != 200 {
		t.Fatalf("list under version 2 = %d %s", rec.Code, rec.Body.String())
	}
	// Version 2 is removed: version 1 is current again, and it is valid, and it allows the read.
	alterVersion(t, w.db.admin, tenant, `DELETE FROM policy_versions WHERE tenant_id = $1 AND version = 2`)
	w.clock.advance(MaxPolicyVersionCacheTTL)
	assertErrorV1(t, w.call(t, handler, tenant, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if line := w.lastLog(t); line["msg"] != "toolgw.policy_version_rewound" || line["version"] != float64(1) || line["verified_version"] != float64(2) {
		t.Fatalf("rewind log = %v", line)
	}
	// Every version removed: not the platform default (which would allow the read).
	alterVersion(t, w.db.admin, tenant, `DELETE FROM policy_versions WHERE tenant_id = $1`)
	w.clock.advance(MaxPolicyVersionCacheTTL)
	assertErrorV1(t, w.call(t, handler, tenant, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	// Version 2 is back.
	storeVersion(t, w.db.admin, tenant, v2)
	w.clock.advance(MaxPolicyVersionCacheTTL)
	if rec := w.call(t, handler, tenant, "dataset.read"); rec.Code != 200 {
		t.Fatalf("read after version 2 is back = %d %s", rec.Code, rec.Body.String())
	}
	got := versionDecisions(t, w.db.admin, tenant)
	if len(got) != 4 || got[1].Reason != reasonPolicyVersionRewound || got[1].Stage != "policy" || got[1].Reasons != reasonPolicyVersionRewound ||
		got[2].Reason != reasonPolicyVersionRewound || got[3].Outcome != "allowed" || got[3].Bundle != "tool-access-v2@"+v2.ContentDigest {
		t.Fatalf("decision rows = %+v", got)
	}
}

// TestTenantPolicyVersionWithoutAKey: a gateway that trusts no policy signing key refuses a
// tenant that has a version and decides a tenant without one by the platform default.
func TestTenantPolicyVersionWithoutAKey(t *testing.T) {
	w := newVersionWorld(t)
	noKey, err := NewTenantPolicy(TenantPolicyOptions{Source: PostgresPolicyVersions{DB: w.db.app}, Logger: slog.New(slog.NewJSONHandler(w.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	published, bare := w.tenant(t), w.tenant(t)
	w.publish(t, published, 1, overlayOf([]string{"dataset.read"}))
	assertErrorV1(t, w.call(t, w.gateway(t, published, noKey), published, "dataset.read"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := versionDecisions(t, w.db.admin, published); len(got) != 1 || got[0].Reason != reasonPolicyVersionInvalid || got[0].Stage != "policy" {
		t.Fatalf("decision rows = %+v", got)
	}
	if line := w.lastLog(t); line["check"] != checkNoKey {
		t.Fatalf("log line = %v", line)
	}
	if rec := w.call(t, w.gateway(t, bare, noKey), bare, "dataset.read"); rec.Code != 200 {
		t.Fatalf("a tenant without a version, no key = %d %s", rec.Code, rec.Body.String())
	}
}

// TestTenantPolicyVersionReadFailureAndTheLibrarySwitch: when the version cannot be read the
// call is 503 with no audit row and no execution, also for a call the platform default would
// allow and for a tenant whose version was cached until a moment ago. A gateway composed
// without a tenant policy never reads the table: the same failure does not touch it.
func TestTenantPolicyVersionReadFailureAndTheLibrarySwitch(t *testing.T) {
	w := newVersionWorld(t)
	published, bare := w.tenant(t), w.tenant(t)
	w.publish(t, published, 1, overlayOf([]string{"acme.widget.list"}))
	withPolicy, bareWithPolicy := w.gateway(t, published, w.policy), w.gateway(t, bare, w.policy)
	if rec := w.call(t, withPolicy, published, "acme.widget.list"); rec.Code != 200 {
		t.Fatalf("list under version 1 = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := w.db.admin.Exec(`REVOKE SELECT ON policy_versions FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = w.db.admin.Exec(`GRANT SELECT ON policy_versions TO tenancy_app`) })

	// Within the cache time the verified version still decides.
	if rec := w.call(t, withPolicy, published, "acme.widget.list"); rec.Code != 200 {
		t.Fatalf("list within the cache time = %d %s", rec.Code, rec.Body.String())
	}
	w.clock.advance(MaxPolicyVersionCacheTTL)
	audits := func(tenant string) int {
		return countOf(t, w.db.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tenant)
	}
	beforePublished, beforeBare, executed := audits(published), audits(bare), w.executor.calls.Load()
	for i := 0; i < 2; i++ {
		assertErrorV1(t, w.call(t, withPolicy, published, "acme.widget.list"), 503, "ERROR_CODE_V1_UNAVAILABLE")
		assertErrorV1(t, w.call(t, bareWithPolicy, bare, "dataset.read"), 503, "ERROR_CODE_V1_UNAVAILABLE")
	}
	if audits(published) != beforePublished || audits(bare) != beforeBare || w.executor.calls.Load() != executed {
		t.Fatal("an unreadable version wrote an audit row or executed a call")
	}

	// Composed without a tenant policy: nothing is read, the platform default decides, also for
	// the tenant that has a version.
	for _, tenant := range []string{published, bare} {
		plain := w.gateway(t, tenant, nil)
		if rec := w.call(t, plain, tenant, "dataset.read"); rec.Code != 200 {
			t.Fatalf("gateway without a tenant policy = %d %s", rec.Code, rec.Body.String())
		}
		assertErrorV1(t, w.call(t, plain, tenant, "acme.widget.list"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}

	// The table is readable again: the version decides again, with no restart.
	if _, err := w.db.admin.Exec(`GRANT SELECT ON policy_versions TO tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if rec := w.call(t, withPolicy, published, "acme.widget.list"); rec.Code != 200 {
		t.Fatalf("list after the table is readable again = %d %s", rec.Code, rec.Body.String())
	}
}

// TestTenantPolicyVersionStoredForms: what PostgreSQL gives back is not what was stored (jsonb
// reorders keys and adds spaces; timestamptz comes back in the session's zone), and the loader
// verifies it all the same: an overlay near the 64 KiB bound whose jsonb text is longer than
// the bound, and the contract's committed test vector, row for row.
func TestTenantPolicyVersionStoredForms(t *testing.T) {
	w := newVersionWorld(t)
	// The gateway's sessions do not run in UTC from here on.
	if _, err := w.db.admin.Exec(`ALTER ROLE tenancy_app SET timezone = 'Asia/Kolkata'`); err != nil {
		t.Fatal(err)
	}
	w.db.app.SetMaxIdleConns(0) // drop the sessions opened before the setting
	w.db.app.SetMaxIdleConns(2)
	var zone string
	if err := w.db.app.QueryRow(`SHOW timezone`).Scan(&zone); err != nil || zone != "Asia/Kolkata" {
		t.Fatalf("session zone = %q, %v", zone, err)
	}

	// 200 rules with the longest names and every environment.
	tenant := newTenantID(t)
	long := []toolFixture{{Name: "tool.n000." + strings.Repeat("x", 118), Description: "Long name", JSONSchema: readSchema, BaseRisk: "low",
		Reversibility: "reversible", Environments: []string{"staging"}}}
	seedTools(t, w.db.app, tenant, long)
	row := w.publish(t, tenant, 1, largeOverlay())
	var stored int
	if err := w.db.admin.QueryRow(`SELECT octet_length(overlay::text) FROM policy_versions WHERE tenant_id = $1`, tenant).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(row.Overlay) > policyversion.MaxCanonicalBytes || stored <= policyversion.MaxCanonicalBytes {
		t.Fatalf("fixture: canonical %d bytes, stored text %d bytes", len(row.Overlay), stored)
	}
	if rec := w.call(t, w.gateway(t, tenant, w.policy), tenant, long[0].Name); rec.Code != 200 {
		t.Fatalf("call under the large overlay = %d %s (log %v)", rec.Code, rec.Body.String(), w.lastLog(t))
	}

	// The contract's vector, stored and read back by the gateway's own reader, with the
	// vector's key trusted. Its signature covers a template digest of its own, so the loader
	// gets as far as the template check, which is after every check of the signature contract.
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "shared", "contracts", "policyversion", "testdata", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		TenantID       string          `json:"tenant_id"`
		Version        int             `json:"version"`
		TemplateID     string          `json:"template_id"`
		TemplateDigest string          `json:"template_digest"`
		Overlay        json.RawMessage `json:"overlay"`
		OverlayDigest  string          `json:"overlay_digest"`
		ContentDigest  string          `json:"content_digest"`
		PublishedAt    string          `json:"published_at"`
		PublicKeyPEM   string          `json:"public_key_pem"`
		KeyID          string          `json:"key_id"`
		Signature      string          `json:"signature"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(policyversion.TimeLayout, v.PublishedAt)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := policyversion.ParsePublicKeysPEM([]byte(v.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(keys...)
	if err != nil {
		t.Fatal(err)
	}
	seedTools(t, w.db.app, v.TenantID, versionTools)
	storeVersion(t, w.db.admin, v.TenantID, PolicyVersionRow{Version: v.Version, TemplateID: v.TemplateID, TemplateDigest: v.TemplateDigest, Overlay: v.Overlay,
		OverlayDigest: v.OverlayDigest, ContentDigest: v.ContentDigest, SigningKeyID: v.KeyID, Signature: v.Signature, PublishedAt: at})
	logs := &bytes.Buffer{}
	vectorPolicy, err := NewTenantPolicy(TenantPolicyOptions{Verifier: verifier, Source: PostgresPolicyVersions{DB: w.db.app}, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	// Read as the gateway reads it (the session's zone is not UTC: published_at comes back
	// with an offset).
	ctx := boundTo(t, v.TenantID)
	stored2, found, err := PostgresPolicyVersions{DB: w.db.app}.CurrentPolicyVersion(ctx)
	if err != nil || !found {
		t.Fatalf("read the vector's row: found %t, %v", found, err)
	}
	if _, offset := stored2.PublishedAt.Zone(); offset == 0 || !stored2.PublishedAt.Equal(at) {
		t.Fatalf("published_at read back = %s, want %s with an offset", stored2.PublishedAt, at)
	}
	if _, check := vectorPolicy.authenticate(v.TenantID, stored2); check != "" {
		t.Fatalf("the vector, read back from PostgreSQL, fails the gateway's loader at %q", check)
	}
	tpl, err := policytemplates.Get(v.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	rec := w.call(t, w.gateway(t, v.TenantID, vectorPolicy), v.TenantID, "dataset.read")
	if tpl.Digest == v.TemplateDigest {
		t.Skip("the vector names the shipped template: nothing more to show here")
	}
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := versionDecisions(t, w.db.admin, v.TenantID); len(got) != 1 || got[0].Reason != reasonPolicyTemplateUnavailable {
		t.Fatalf("decision rows = %+v", got)
	}
	if !strings.Contains(logs.String(), `"check":"template_digest"`) {
		t.Fatalf("log = %s", logs.String())
	}
}
