//go:build integration

package hybrid

// Production ledger over PostgreSQL 18.6 as the RLS-bound tenancy_app role, with governance
// 0014 applied by the embedded runner. The eval-run producer left with the data plane (
//); ledger rows and items written before the split stay, so these tests seed them as the
// producer stored them (admin role) and check what still reads them: lease expiry on work-pull,
// UUIDv8 items below the cursor, and the expiry sweep.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type producerFx struct {
	*itFx
	metrics *ProducerMetrics
}

func newProducerIT(t *testing.T) *producerFx {
	t.Helper()
	fx := &producerFx{itFx: newIT(t), metrics: NewProducerMetrics()}
	fx.svc.metrics = fx.metrics
	return fx
}

func tenantCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func (fx *producerFx) audits(t *testing.T, tenant, action string) int {
	t.Helper()
	return count(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenant, action)
}

func (fx *producerFx) events(t *testing.T, tenant, typ string) int {
	t.Helper()
	return count(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenant, typ)
}

// seedProduced writes one eval_run ledger row and its items as the eval producer stored them
// before the split: a descriptor and expires_at = lease_until on every item.
func (fx *producerFx) seedProduced(t *testing.T, tenant, dp, runID string, lease time.Time, ids ...string) {
	t.Helper()
	issued := fx.clock.Now()
	if _, err := fx.admin.Exec(`INSERT INTO hybrid_work_production (tenant_id, source_kind, source_id, dataplane_id, item_count, state, lease_until, created_at)
		VALUES ($1, 'eval_run', $2, $3, $4, 'enqueued', $5, $6)`, tenant, runID, dp, len(ids), lease, issued); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		capability, kind := "dep.eval.grade", "grade"
		if i == 0 {
			capability, kind = "dep.eval.run", "run"
		}
		descriptor := `{"evaluation_run_id":"` + runID + `","kind":"` + kind + `"}`
		if _, err := fx.admin.Exec(`INSERT INTO hybrid_work_items (tenant_id, id, dataplane_id, capability, environment, issued_at, descriptor, expires_at)
			VALUES ($1, $2, $3, $4, 'hybrid-dp', $5, $6::jsonb, $7)`, tenant, id, dp, capability, issued, descriptor, lease); err != nil {
			t.Fatal(err)
		}
	}
}

// pullPage pulls one page with the given cursor and decodes the items.
func (fx *producerFx) pullPage(t *testing.T, tenant, dp, cursor string) ([]map[string]any, string) {
	t.Helper()
	r := fx.pull(t, tenant, dp, tenant, dp, cursor)
	if r.code != http.StatusOK {
		t.Fatalf("pull = %+v", r)
	}
	return decodePull(t, r.body)
}

// TestExpiredItemsNotDelivered: stored produced items are delivered with their descriptor and
// expires_at while the lease runs; once it has passed, work-pull delivers none of them (the
// legacy item without a lease is still delivered).
func TestExpiredItemsNotDelivered(t *testing.T) {
	fx := newProducerIT(t)
	fx.register(t, tenantA, planeA)
	fx.enqueue(t, tenantA, planeA, itemID(1))
	leaseAt := fx.clock.Now().Add(MinWorkLease)
	fx.seedProduced(t, tenantA, planeA, runA, leaseAt, itemID(2), itemID(3))
	items, _ := fx.pullPage(t, tenantA, planeA, "")
	if len(items) != 3 {
		t.Fatalf("before expiry %d items", len(items))
	}
	lease := leaseAt.UTC().Format(time.RFC3339Nano)
	for _, it := range items {
		if it["id"] == itemID(1) {
			if _, has := it["expires_at"]; has {
				t.Fatalf("legacy item carries expires_at: %v", it)
			}
			continue
		}
		if it["expires_at"] != lease || it["descriptor"] == nil {
			t.Fatalf("produced item %v (lease %s)", it, lease)
		}
	}
	fx.clock.advance(MinWorkLease)
	items, _ = fx.pullPage(t, tenantA, planeA, "")
	if len(items) != 1 || items[0]["id"] != itemID(1) {
		t.Fatalf("after expiry %v", items)
	}
}

// TestPlacedItemsBelowCursorDelivered: deterministic UUIDv8 ids can sort below the data
// plane's cursor; the page after the cursor is empty and answers the empty cursor, and the next
// pass delivers them (delayed, never lost).
func TestPlacedItemsBelowCursorDelivered(t *testing.T) {
	fx := newProducerIT(t)
	fx.register(t, tenantA, planeA)
	high := "ffffffff-ffff-7fff-bfff-ffffffffffff"
	fx.enqueue(t, tenantA, planeA, high)
	items, cursor := fx.pullPage(t, tenantA, planeA, "")
	if len(items) != 1 || cursor == "" {
		t.Fatalf("first pass %v %q", items, cursor)
	}
	low := "1aaaaaaa-0000-8000-8000-000000000001"
	want := map[string]bool{itemV8: true, low: true}
	for id := range want {
		if id >= high {
			t.Fatalf("fixture: %s does not sort below the cursor", id)
		}
	}
	fx.seedProduced(t, tenantA, planeA, runA, fx.clock.Now().Add(DefaultWorkLease), itemV8, low)
	items, next := fx.pullPage(t, tenantA, planeA, cursor)
	if len(items) != 0 || next != "" {
		t.Fatalf("after cursor %v %q (want empty page and reset)", items, next)
	}
	items, _ = fx.pullPage(t, tenantA, planeA, next)
	got := map[string]bool{}
	for _, it := range items {
		got[it["id"].(string)] = true
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("placed item %s not delivered on the next pass: %v", id, items)
		}
	}
}

// TestExpirySweepAuditsOnce: the retention sweep after the lease marks the ledger row expired
// exactly once, with one agp.hybrid.work.expired audit row and event; later sweeps add nothing.
// A sweep before the lease ends expires nothing, and other data planes are untouched.
func TestExpirySweepAuditsOnce(t *testing.T) {
	fx := newProducerIT(t)
	fx.register(t, tenantA, planeA)
	fx.register(t, tenantA, planeB)
	ctx := tenantCtx(t, tenantA)
	lease := fx.clock.Now().Add(time.Hour)
	fx.seedProduced(t, tenantA, planeA, runA, lease, itemID(2), itemID(3))
	fx.seedProduced(t, tenantA, planeB, runB, lease, itemID(4), itemID(5))
	if _, _, err := fx.svc.Prune(ctx, tenantA, planeA, fx.clock.Now().Add(59*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if e := fx.audits(t, tenantA, actionWorkExpired); e != 0 {
		t.Fatalf("expired before the lease: %d", e)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := fx.svc.Prune(ctx, tenantA, planeA, fx.clock.Now().Add(time.Hour+time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if a, e := fx.audits(t, tenantA, actionWorkExpired), fx.events(t, tenantA, actionWorkExpired); a != 1 || e != 1 {
		t.Fatalf("expired audit %d events %d", a, e)
	}
	var states string
	if err := fx.admin.QueryRow(`SELECT string_agg(dataplane_id || '=' || state, ',' ORDER BY dataplane_id) FROM hybrid_work_production`).Scan(&states); err != nil ||
		states != planeA+"=expired,"+planeB+"=enqueued" {
		t.Fatalf("ledger %q %v", states, err)
	}
	if got := counterValue(t, fx.metrics.Expired); got != 1 {
		t.Fatalf("expired counter %v", got)
	}
	var payload []byte
	if err := fx.admin.QueryRow(`SELECT payload_redacted FROM audit_events WHERE tenant_id = $1 AND action = $2`, tenantA, actionWorkExpired).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(payload, &fields); err != nil || fields["item_count"] != "2" || fields["dataplane_id"] != planeA {
		t.Fatalf("expired audit payload %s %v", payload, err)
	}
}
