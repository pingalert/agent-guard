package kafka

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"
)

type failingDeduper struct{}

func (failingDeduper) FirstSeen(context.Context, string, string, string) (bool, error) {
	return false, errors.New("store down")
}

// F7: a duplicate delivery is visible once. The deduplication key is the idempotency-key
// header (derived from the outbox event id), scoped by tenant.
func TestReceiverDeduplicatesDuplicateDelivery(t *testing.T) {
	ctx := context.Background()
	dedup := NewMemoryDeduper()
	receiver := Receiver{TopicPrefix: prefix, TenantID: tenantA, Dedup: dedup}
	record := parityRecord(t)
	event, first, err := receiver.Handle(ctx, record)
	if err != nil || !first || !proto.Equal(event, parityEvent(t)) {
		t.Fatalf("first delivery: %v %v", first, err)
	}
	for i := 0; i < 3; i++ {
		event, first, err = receiver.Handle(ctx, parityRecord(t))
		if err != nil || first || event == nil {
			t.Fatalf("duplicate %d visible again: %v %v", i, first, err)
		}
	}
	other := parityEvent(t)
	other.Id = "01999999-0000-7000-8000-0000000000a2"
	other.Idempotencykey = "parity-key-2"
	otherRecord, err := Encode(prefix, tenantA, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, first, err := receiver.Handle(ctx, otherRecord); err != nil || !first {
		t.Fatalf("a different event was deduplicated: %v %v", first, err)
	}
	// The same outbox event id under another tenant is an independent key.
	foreign := parityEvent(t)
	foreign.Tenantid = tenantB
	foreignRecord, err := Encode(prefix, tenantB, foreign)
	if err != nil {
		t.Fatal(err)
	}
	if _, first, err := (Receiver{TopicPrefix: prefix, TenantID: tenantB, Dedup: dedup}).Handle(ctx, foreignRecord); err != nil || !first {
		t.Fatalf("tenants share a deduplication key: %v %v", first, err)
	}
	// A tampered or foreign record never reaches the deduper.
	before := dedup.Len()
	if _, first, err := receiver.Handle(ctx, foreignRecord); !errors.Is(err, ErrInvalidRecord) || first {
		t.Fatalf("foreign record handled: %v %v", first, err)
	}
	if dedup.Len() != before {
		t.Fatal("a rejected record was recorded as seen")
	}
	// Fail closed: without a deduper, or when it fails, nothing is reported as first-seen.
	if _, first, err := (Receiver{TopicPrefix: prefix, TenantID: tenantA}).Handle(ctx, record); err == nil || first {
		t.Fatalf("receiver without a deduper: %v %v", first, err)
	}
	if _, first, err := (Receiver{TopicPrefix: prefix, TenantID: tenantA, Dedup: failingDeduper{}}).Handle(ctx, record); err == nil || first {
		t.Fatalf("failing deduper: %v %v", first, err)
	}
}
