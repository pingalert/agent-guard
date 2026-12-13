package hybrid

// Production-ledger unit tests (NT4). The eval-run producer left with the data
// plane; what stays is the delivery of stored items (a producer's deterministic
// UUIDv8 id round-trips through the work-pull cursor), the lease settings, Enqueue's expiry
// check and the expiry payload shape. The ledger's Postgres paths and the expiry sweep are in
// producer_integration_test.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	runA = "01900000-0000-7000-8000-00000000d0a1"
	runB = "01900000-0000-7000-8000-00000000d0b1"
	// itemV8 is a canonical UUIDv8 item id, the shape a deterministic producer writes.
	itemV8 = "aaf4f02c-127c-88a9-b8b4-9d4ba00cf2e5"
)

// TestV8ItemIDCursor: a stored item with a UUIDv8 id (N1's widened item-id check) round-trips
// through the work-pull cursor, so such items stay deliverable.
func TestV8ItemIDCursor(t *testing.T) {
	if !itemUUID.MatchString(itemV8) || uuidV7.MatchString(itemV8) {
		t.Fatalf("%s is not a canonical UUIDv8", itemV8)
	}
	cursor := encodeCursor(cursorKey, tenantA, planeA, itemV8)
	if cursor == "" {
		t.Fatal("v8 id has no cursor")
	}
	if back, err := decodeCursor(cursorKey, tenantA, planeA, cursor); err != nil || back != itemV8 {
		t.Fatalf("cursor round trip %q %v", back, err)
	}
}

// TestLeaseNotAboveRetention: HYBRID_WORK_LEASE defaults to 24h, is bounded 15m..7d and may not
// exceed HYBRID_WORK_RETENTION (a start error); an item's expires_at must follow its issued_at.
func TestLeaseNotAboveRetention(t *testing.T) {
	env := func(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }
	if c, err := ConfigFromEnv(env(nil)); err != nil || c.WorkLease != 24*time.Hour {
		t.Fatalf("default %v %v", c.WorkLease, err)
	}
	for name, kv := range map[string]map[string]string{
		"above retention": {"HYBRID_WORK_LEASE": "48h", "HYBRID_WORK_RETENTION": "24h"},
		"above default":   {"HYBRID_WORK_RETENTION": "12h"},
		"below minimum":   {"HYBRID_WORK_LEASE": "14m"},
		"above maximum":   {"HYBRID_WORK_LEASE": "169h", "HYBRID_WORK_RETENTION": "8760h"},
		"garbage":         {"HYBRID_WORK_LEASE": "a day"},
	} {
		if _, err := ConfigFromEnv(env(kv)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if c, err := ConfigFromEnv(env(map[string]string{"HYBRID_WORK_LEASE": "2h", "HYBRID_WORK_RETENTION": "2h"})); err != nil || c.WorkLease != 2*time.Hour {
		t.Fatalf("lease == retention refused: %v", err)
	}
	// An item's expires_at must follow its issued_at (Enqueue's own check, any capability).
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	for _, expires := range []time.Time{t0, t0.Add(-time.Second)} {
		item := WorkItem{ID: itemID(1), TenantID: tenantA, DataplaneID: planeA, Capability: "crm.contacts.lookup", Environment: "hybrid-dp",
			IssuedAt: t0, ExpiresAt: expires}
		if err := validateItem(ctx, item); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expires_at %v <= issued_at accepted", expires)
		}
	}
}

// TestAuditPayloadShape: the expired payload carries string values only (P0 payload_safe) with
// exactly the documented keys.
func TestAuditPayloadShape(t *testing.T) {
	lease := t0.Add(DefaultWorkLease)
	p := expiredPayload("eval_run", runA, planeA, 3, lease)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic map[string]any
	if err := dec.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	keys := []string{"dataplane_id", "item_count", "lease_until", "source_id", "source_kind"}
	if len(generic) != len(keys) {
		t.Fatalf("keys %v", generic)
	}
	for _, k := range keys {
		if _, ok := generic[k].(string); !ok {
			t.Fatalf("expired.%s is %T, not a string", k, generic[k])
		}
	}
	if strings.Count(string(raw), "{") != 1 || strings.Contains(string(raw), "[") {
		t.Fatalf("payload is not flat: %s", raw)
	}
	if p["item_count"] != "3" || p["lease_until"] != lease.Format(time.RFC3339Nano) || p["source_id"] != runA {
		t.Fatalf("expired payload %v", p)
	}
}

// counterValue reads one counter (or counter-vec child) through a throwaway registry.
func counterValue(t *testing.T, c prometheus.Collector) float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total := 0.0
	for _, f := range families {
		for _, m := range f.GetMetric() {
			total += m.GetCounter().GetValue()
		}
	}
	return total
}
