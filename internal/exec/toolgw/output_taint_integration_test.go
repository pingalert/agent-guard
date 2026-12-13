//go:build integration

package toolgw

// integration tests: the registry read of the output attributes on Postgres 18.6 (governance 0043,
//) and the output taint stamp on Valkey 9.1.2.

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	attrTool     = "01980000-0000-7000-8000-0000000000f1"
	attrToolB    = "01980000-0000-7000-8000-0000000000f2"
	attrChange   = "01980000-0000-7000-8000-0000000000f3"
	attrApprover = "01980000-0000-7000-8000-0000000000f4"
)

// seedVersion2 adds version 2 of toolID (legacy, no author) as tenancy_app.
func seedVersion2(t *testing.T, db *sql.DB, tenant, toolID string) {
	t.Helper()
	inTenant(t, db, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility,
			environments, classification, classified_by, created_at, idempotency_key)
			VALUES (gen_random_uuid(), $1, $2, 2, NULL, '{"type":"object"}', 'low'::agp_tool_base_risk, 'reversible'::agp_tool_reversibility, ARRAY['local'],
			'legacy', NULL, now(), 'version-' || gen_random_uuid()::text)`, tenant, toolID); err != nil {
			t.Fatal(err)
		}
	})
}

// approveAttributes records an approved, waiting tool_attributes change request for version 1 of the tool (as
// the owner) and its attributes row (as tenancy_app, through governance 0043's guard).
func approveAttributes(t *testing.T, fx *pgFixture, tenant, changeID, toolID, name string, want OutputAttributes) {
	t.Helper()
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_attributes', 'tool-attrs:' || $3::text || '@1',
		jsonb_build_object('tool_name', $3::text, 'tool_version', 1, 'output_classification', $6::text, 'reads_private_data', $7::boolean,
			'ingests_untrusted_content', $8::boolean, 'external_egress', $9::boolean, 'output_schema', null, 'base_revision', 0),
		repeat('a', 64), $4::uuid, 'operator', $5::uuid, 'change-approver', 'approved', 'waiting',
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), 'cr-' || $1::uuid::text, repeat('b', 64))`,
		changeID, tenant, name, classMaker, attrApprover, string(want.Classification), want.ReadsPrivateData, want.IngestsUntrustedContent, want.ExternalEgress); err != nil {
		t.Fatal(err)
	}
	inTenant(t, fx.app, tenant, func(ctx context.Context, tx *sql.Tx) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification, reads_private_data,
			ingests_untrusted_content, external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
			VALUES ($1, $2, 1, $3, $4, $5, $6, NULL, 1, $7, $8, now())`, tenant, toolID, string(want.Classification), want.ReadsPrivateData,
			want.IngestsUntrustedContent, want.ExternalEgress, changeID, attrApprover); err != nil {
			t.Fatal(err)
		}
	})
}

func lookupVersion(t *testing.T, fx *pgFixture, tenant, name string, version int) Capability {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PostgresCapabilities{DB: fx.app}.Lookup(ctx, name, version)
	if err != nil {
		t.Fatalf("Lookup(%s@%d) in %s: %v", name, version, tenant, err)
	}
	return got
}

// TestCapabilityReadsOutputAttributes (F14): the registry read gives a version without an attributes row the
// worst case, unapproved; an approved row is read as approved with its values for its own version only; another
// tenant's tool of the same name reads its own (unset) attributes.
func TestCapabilityReadsOutputAttributes(t *testing.T) {
	fx := startPostgres(t)
	seedClassified(t, fx.app, classTenantA, attrTool, "repo.fetch_url", "legacy", "low", "reversible")
	seedVersion2(t, fx.app, classTenantA, attrTool)
	seedClassified(t, fx.app, classTenantB, attrToolB, "repo.fetch_url", "legacy", "low", "reversible")
	for _, version := range []int{1, 2} {
		if got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", version); got.Output != WorstCaseOutput() {
			t.Fatalf("unset version %d reads %+v, want the worst case, unapproved", version, got.Output)
		}
	}
	want := OutputAttributes{Approved: true, Classification: taint.Confidential, IngestsUntrustedContent: true}
	approveAttributes(t, fx, classTenantA, attrChange, attrTool, "repo.fetch_url", want)
	if got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", 1); got.Output != want || got.outputAttributes() != want {
		t.Fatalf("approved version 1 reads %+v", got.Output)
	}
	if got := lookupVersion(t, fx, classTenantA, "repo.fetch_url", 2); got.Output != WorstCaseOutput() {
		t.Fatalf("version 2 reads %+v: another version's attributes", got.Output)
	}
	if got := lookupVersion(t, fx, classTenantB, "repo.fetch_url", 1); got.Output != WorstCaseOutput() {
		t.Fatalf("tenant B reads %+v: tenant A's attributes", got.Output)
	}
}

// TestStampOnValkey (F15): on Valkey 9.1.2 with the run-taint store as reader and merger, where the
// tenant enforces: a live call to a worst-case tool joins secret, pii and untrusted-input into its run without
// extending the key's TTL, and the run's next call to that egress tool is denied taint_flow_denied; a run whose
// key is gone by the time the output is stamped is not recreated and the output is withheld; a key another
// tenant took over is left exactly as it was and the output is withheld.
func TestStampOnValkey(t *testing.T) {
	ctx := context.Background()
	addr, password := startValkey(t)
	store, err := taint.NewValkeyRunStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	newRun := func() taint.Run {
		id, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		run := taint.Run{ID: id, LeaseUntil: time.Now().Add(time.Minute)}
		if err = store.Start(ctx, tenantA, run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	installRunTaintForTest(t, RunTaintHook{Reader: store, Merger: store, Enforce: enforceFor(tenantA)})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), allowAllPolicy(), &fakeHistory{}, 0)
	call := func(key, run string, dryRun bool) int {
		return post(t, h.gw, outputCall(key, "dataset.read", map[string]any{AgentRunLabel: run}, dryRun, "")).Code
	}

	r1 := newRun()
	key1 := taint.RunKey(r1.ID)
	pttlBefore, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key1)[0], 10, 64)
	if code := call("stamp-it-1", r1.ID, false); code != 200 {
		t.Fatalf("live call = %d", code)
	}
	pttlAfter, _ := strconv.ParseInt(valkeyRaw(t, addr, password, "PTTL", key1)[0], 10, 64)
	if pttlAfter == -1 || pttlAfter > pttlBefore {
		t.Fatalf("PTTL before %d, after %d: the stamp changed the key's expiry", pttlBefore, pttlAfter)
	}
	members := valkeyRaw(t, addr, password, "SMEMBERS", key1)
	if want := []string{"c:secret", "l:pii", "l:untrusted-input", "o:" + tenantA, "s:started"}; !slices.Equal(members, want) {
		t.Fatalf("run members %v, want %v", members, want)
	}
	if code := call("stamp-it-2", r1.ID, true); code != 403 {
		t.Fatalf("the run's next call to an egress tool = %d, want 403", code)
	}
	if got := lastRecord(t, h); got.Reason != ReasonTaintFlowDenied {
		t.Fatalf("row reason %s, want taint_flow_denied", got.Reason)
	}

	r2 := newRun()
	key2 := taint.RunKey(r2.ID)
	h.executor.before = func(Call) { valkeyRaw(t, addr, password, "DEL", key2) }
	if code := call("stamp-it-3", r2.ID, false); code != 503 {
		t.Fatalf("a run lost before the stamp = %d, want 503", code)
	}
	if exists := valkeyRaw(t, addr, password, "EXISTS", key2); !slices.Equal(exists, []string{"0"}) {
		t.Fatalf("the stamp recreated a lost run key: EXISTS %v", exists)
	}

	r3 := newRun()
	key3 := taint.RunKey(r3.ID)
	h.executor.before = func(Call) {
		valkeyRaw(t, addr, password, "DEL", key3)
		valkeyRaw(t, addr, password, "SADD", key3, "o:"+tenantB, "s:started")
	}
	if code := call("stamp-it-4", r3.ID, false); code != 503 {
		t.Fatalf("a run another tenant took over = %d, want 503", code)
	}
	if members := valkeyRaw(t, addr, password, "SMEMBERS", key3); !slices.Equal(members, []string{"o:" + tenantB, "s:started"}) {
		t.Fatalf("another tenant's run was written: %v", members)
	}
}
