package toolgw

import (
	"encoding/json"
	"testing"
	"time"
)

// TestCapabilityCacheCopiesOutputSchema: a caller that changes the approved output_schema of the capability
// it got changes no cached entry, and a capability without one stays without one.
func TestCapabilityCacheCopiesOutputSchema(t *testing.T) {
	registry, clock := newRegistryFake(), &testClock{now: time.Now()}
	cache := newCacheUnderTest(t, registry, clock)
	ctx := tenantCtx(t, tenantA)
	typed := registryCapability("dataset.read", 1, "low")
	typed.OutputSchema = json.RawMessage(`{"type":"object"}`)
	registry.set(tenantA, typed)
	registry.set(tenantA, registryCapability("dataset.write", 1, "low"))
	for i := 0; i < 3; i++ {
		got, err := cache.Lookup(ctx, "dataset.read", 1)
		if err != nil || string(got.OutputSchema) != `{"type":"object"}` {
			t.Fatalf("lookup %d: %q %v", i, got.OutputSchema, err)
		}
		got.OutputSchema[1] = 'X'
		if untyped, err := cache.Lookup(ctx, "dataset.write", 1); err != nil || untyped.OutputSchema != nil {
			t.Fatalf("lookup %d of a capability without a schema: %q %v", i, untyped.OutputSchema, err)
		}
	}
}
