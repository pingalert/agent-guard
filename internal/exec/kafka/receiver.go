package kafka

import (
	"context"
	"errors"
	"sync"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// ErrDeduplication means the deduplication store could not decide; the record must not be
// treated as first-seen.
var ErrDeduplication = errors.New("kafka: deduplication unavailable")

// Deduper records that (tenant, key) was seen and reports whether this was the first time.
// A durable implementation is a unique constraint on (tenant_id, idempotency_key), such as
// the P0 consumer_events table.
type Deduper interface {
	FirstSeen(ctx context.Context, tenant, key, eventID string) (bool, error)
}

// MemoryDeduper is a process-local Deduper for tests and single-process consumers. It does
// not survive a restart.
type MemoryDeduper struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func NewMemoryDeduper() *MemoryDeduper { return &MemoryDeduper{seen: map[string]struct{}{}} }

func (d *MemoryDeduper) FirstSeen(_ context.Context, tenant, key, _ string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := tenant + "\x00" + key
	if _, ok := d.seen[id]; ok {
		return false, nil
	}
	d.seen[id] = struct{}{}
	return true, nil
}

// Len is the number of distinct keys seen.
func (d *MemoryDeduper) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

// Receiver is the reference consumer of the record contract, bound to one tenant.
type Receiver struct {
	TopicPrefix string
	TenantID    string
	Dedup       Deduper
}

// Handle decodes a record (fail closed) and reports whether its event is visible for the
// first time. A duplicate delivery returns the event with first == false: acknowledge it and
// do not apply it again. A rejected record never reaches the deduper.
func (r Receiver) Handle(ctx context.Context, record Record) (*platformv1.PlatformCloudEventV1, bool, error) {
	event, key, err := Decode(r.TopicPrefix, r.TenantID, record)
	if err != nil {
		return nil, false, err
	}
	if r.Dedup == nil {
		return nil, false, ErrDeduplication
	}
	first, err := r.Dedup.FirstSeen(ctx, r.TenantID, key, event.Id)
	if err != nil {
		return nil, false, ErrDeduplication
	}
	return event, first, nil
}
