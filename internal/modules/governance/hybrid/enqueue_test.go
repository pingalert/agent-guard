package hybrid

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestEnqueueRefusesDescriptor: the eval producer left with the data plane
//, so no capability has a descriptor schema: an item carrying any descriptor,
// including one the eval schema accepted on dep.eval.grade, is ErrInvalid before the
// transaction is touched (nil here). The same item without a descriptor passes validation.
func TestEnqueueRefusesDescriptor(t *testing.T) {
	const tenant = "01900000-0000-7000-8000-0000000000a1"
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	expires := issued.Add(time.Hour)
	// A grade descriptor exactly as the eval producer built it (closed schema, tenant keys).
	evalGrade := []byte(`{"evaluation_run_id":"01900000-0000-7000-8000-0000000000b1","kind":"grade","batch_index":1,` +
		`"cases":[{"record_id":"01900000-0000-7000-8000-0000000000c1","payload_ref":"tenants/` + tenant + `/cases/c1.json"}],` +
		`"graders":["exact_match"],"rubric_version_id":"01900000-0000-7000-8000-0000000000d1","rubric_dimensions":[{"key":"accuracy","type":"number"}],` +
		`"pins_digest":"sha256:` + strings.Repeat("ab", 32) + `","expires_at":"` + expires.Format(time.RFC3339Nano) + `"}`)
	base := WorkItem{ID: "01900000-0000-7000-8000-0000000000e1", TenantID: tenant, DataplaneID: "dp-east-1", Capability: "dep.eval.grade",
		Environment: "hybrid-dp", IssuedAt: issued, ExpiresAt: expires}
	if err := validateItem(ctx, base); err != nil {
		t.Fatalf("item without a descriptor: %v", err)
	}
	for name, item := range map[string]WorkItem{
		"eval grade descriptor": withDescriptor(base, evalGrade),
		"other capability":      withCapability(withDescriptor(base, []byte(`{"kind":"x"}`)), "agp.sre.probe"),
		"empty object":          withDescriptor(base, []byte(`{}`)),
		"eval run, no expiry":   withExpiry(withCapability(withDescriptor(base, evalGrade), "dep.eval.run"), time.Time{}),
	} {
		if err := validateItem(ctx, item); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: validateItem = %v, want ErrInvalid", name, err)
		}
		if err := Enqueue(ctx, nil, item); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Enqueue = %v, want ErrInvalid before the transaction", name, err)
		}
	}
}

func withDescriptor(it WorkItem, raw []byte) WorkItem { it.Descriptor = raw; return it }
func withCapability(it WorkItem, c string) WorkItem   { it.Capability = c; return it }
func withExpiry(it WorkItem, at time.Time) WorkItem   { it.ExpiresAt = at; return it }
