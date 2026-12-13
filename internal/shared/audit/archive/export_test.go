package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ---- shared unit-test fixtures (also compiled into the integration build) ----

type trailFixture struct {
	TenantID        string    `json:"tenant_id"`
	ForeignTenantID string    `json:"foreign_tenant_id"`
	AgentID         string    `json:"agent_id"`
	PrincipalID     string    `json:"principal_id"`
	WindowEnd       time.Time `json:"window_end"`
	WindowDays      int       `json:"window_days"`
	SegmentSize     int       `json:"segment_size"`
	Events          []struct {
		OffsetMinutes int               `json:"offset_minutes"`
		Action        string            `json:"action"`
		Resource      string            `json:"resource"`
		Outcome       string            `json:"outcome"`
		Payload       map[string]string `json:"payload"`
	} `json:"events"`
}

func loadJSON(t *testing.T, name string, into any) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatal(err)
	}
}

func loadTrail(t *testing.T) trailFixture {
	t.Helper()
	var f trailFixture
	loadJSON(t, "trail-30d.json", &f)
	if len(f.Events) != 60 || f.WindowDays != 30 {
		t.Fatalf("unexpected trail fixture: %d events, %d days", len(f.Events), f.WindowDays)
	}
	return f
}

func (f trailFixture) windowStart() time.Time {
	return f.WindowEnd.Add(-time.Duration(f.WindowDays) * 24 * time.Hour)
}

// chain builds the fixture as a P0 hash chain (audit.HashEvent) with synthetic sequences.
func (f trailFixture) chain(t *testing.T) []SegmentEvent {
	t.Helper()
	previous := strings.Repeat("0", 64)
	out := make([]SegmentEvent, 0, len(f.Events))
	for i, fe := range f.Events {
		payload, err := json.Marshal(fe.Payload)
		if err != nil {
			t.Fatal(err)
		}
		e := audit.Event{
			ID: testUUID(0xe000 + i), TenantID: f.TenantID,
			OccurredAt: f.windowStart().Add(time.Duration(fe.OffsetMinutes) * time.Minute).UTC(),
			Actor:      "principal:fixture", Action: fe.Action, Resource: fe.Resource, Outcome: fe.Outcome,
			RequestID: "req-fixture", TraceID: "0af7651916cd43dd8448eb211c80319c", PolicyBundle: "rbac.matrix.v1:fixture",
			Payload: payload, PreviousHash: previous,
		}
		e.EventHash = audit.HashEvent(e, previous)
		previous = e.EventHash
		out = append(out, SegmentEventFrom(int64(100+i*3), e))
	}
	return out
}

func testUUID(n int) string {
	return "01999999-0000-7000-8000-" + strings.Repeat("0", 12-len(hexString(n))) + hexString(n)
}

func hexString(n int) string {
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%16]}, b...)
		n /= 16
	}
	return string(b)
}

func tenantCtx(t *testing.T, tenant, role, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	if role != "" {
		ctx = audit.WithVerifiedIdentity(ctx, role, principal)
	}
	return ctx
}

// memoryStore mirrors the P0 S3 Store key semantics: Put takes a tenant-relative key,
// Get takes the full tenants/{tenant}/ key and never crosses tenants.
type memoryStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
}

func newMemoryStore() *memoryStore { return &memoryStore{objects: map[string][]byte{}} }

func (m *memoryStore) Put(ref object.ObjectRef, body []byte) error {
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if ref.SHA256 != "" && ref.SHA256 != hex.EncodeToString(sum[:]) {
		return errors.New("object store rejected")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[key] = append([]byte(nil), body...)
	m.puts++
	return nil
}

func (m *memoryStore) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	body, ok := m.objects[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	sum := sha256.Sum256(body)
	return object.ObjectRef{TenantID: tenantID, Key: key, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}, append([]byte(nil), body...), nil
}

type memoryIndex struct{ records []SegmentRecord }

func (m *memoryIndex) Segments(ctx context.Context, tenantID string) ([]SegmentRecord, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenantID {
		return nil, ErrNotFound
	}
	var out []SegmentRecord
	for _, r := range m.records {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

// archiveFixture exports the fixture chain into a memory store and index.
func archiveFixture(t *testing.T, f trailFixture) (*memoryStore, *memoryIndex, []Segment) {
	t.Helper()
	segments, err := BuildSegments(f.TenantID, 0, strings.Repeat("0", 64), f.chain(t), f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	store, index := newMemoryStore(), &memoryIndex{}
	for _, s := range segments {
		record, err := PutSegment(store, s, f.WindowEnd)
		if err != nil {
			t.Fatal(err)
		}
		index.records = append(index.records, record)
	}
	return store, index, segments
}

// ---- export unit tests ----

func TestBuildSegmentsSplitsBySizeAndMonth(t *testing.T) {
	f := loadTrail(t)
	segments, err := BuildSegments(f.TenantID, 0, strings.Repeat("0", 64), f.chain(t), f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	previous := strings.Repeat("0", 64)
	for i, s := range segments {
		if s.Index != int64(i) || len(s.Events) == 0 || len(s.Events) > f.SegmentSize || s.PreviousHash != previous {
			t.Fatalf("segment %d malformed: index=%d events=%d prev=%s", i, s.Index, len(s.Events), s.PreviousHash)
		}
		month := s.Events[0].OccurredAt[:7]
		for _, e := range s.Events {
			if e.OccurredAt[:7] != month {
				t.Fatalf("segment %d spans months %s and %s", i, month, e.OccurredAt[:7])
			}
		}
		key, err := s.ObjectKey()
		if err != nil || !strings.HasPrefix(key, "tenants/"+f.TenantID+"/audit-archive/"+strings.Replace(month, "-", "/", 1)+"/") {
			t.Fatalf("segment %d key %q: %v", i, key, err)
		}
		previous = s.LastEventHash
		total += len(s.Events)
	}
	if total != 60 || len(segments) < 5 {
		t.Fatalf("segments=%d events=%d", len(segments), total)
	}
	if _, err := BuildSegments(f.TenantID, 0, strings.Repeat("0", 64), f.chain(t), 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero segment size accepted: %v", err)
	}
	if _, err := BuildSegments("not-a-tenant", 0, strings.Repeat("0", 64), f.chain(t), 16); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid tenant accepted: %v", err)
	}
}

func TestPutSegmentIsWriteOnce(t *testing.T) {
	f := loadTrail(t)
	store, _, segments := archiveFixture(t, f)
	before := store.puts
	// Re-exporting identical bytes is an idempotent no-op (crash recovery).
	if _, err := PutSegment(store, segments[0], f.WindowEnd); err != nil {
		t.Fatalf("identical re-put: %v", err)
	}
	if store.puts != before {
		t.Fatal("identical segment rewritten")
	}
	changed := segments[0]
	changed.Events = append([]SegmentEvent(nil), changed.Events...)
	changed.Events[0].Outcome = "rewritten"
	if _, err := PutSegment(store, changed, f.WindowEnd); !errors.Is(err, ErrConflict) {
		t.Fatalf("overwrite of WORM segment accepted: %v", err)
	}
	record, err := PutSegment(newMemoryStore(), segments[0], f.WindowEnd)
	if err != nil || record.RetentionClass != string(ClassAuditEvents) || !record.RetainUntil.Equal(f.WindowEnd.Add(365*24*time.Hour)) {
		t.Fatalf("record retention = %+v: %v", record, err)
	}
}

// ---- orphan adoption ----

// orphanOf is want cut to its first k events, as a cut-short export would have put it.
func orphanOf(want Segment, k int) Segment {
	prefix := want
	prefix.Events = append([]SegmentEvent(nil), want.Events[:k]...)
	prefix.LastSequence, prefix.LastEventHash = want.Events[k-1].Sequence, want.Events[k-1].EventHash
	return prefix
}

func firstSegment(t *testing.T, f trailFixture) (Segment, []SegmentEvent) {
	t.Helper()
	chain := f.chain(t)
	segments, err := BuildSegments(f.TenantID, 0, strings.Repeat("0", 64), chain, f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	want := segments[0]
	if want.Index != 0 || want.PreviousHash != strings.Repeat("0", 64) || len(want.Events) < 3 {
		t.Fatalf("first segment unusable: index=%d events=%d", want.Index, len(want.Events))
	}
	return want, chain
}

func TestExportAdoptsOrphanedPrefix(t *testing.T) {
	f := loadTrail(t)
	want, chain := firstSegment(t, f)
	store := newMemoryStore()
	if _, err := PutSegment(store, orphanOf(want, 2), f.WindowEnd); err != nil {
		t.Fatal(err)
	}
	key, _ := want.ObjectKey()
	stored := append([]byte(nil), store.objects[key]...)
	puts := store.puts
	record, err := putOrAdopt(store, want, f.WindowEnd)
	if err != nil {
		t.Fatalf("orphaned prefix not adopted: %v", err)
	}
	if record.SHA256 != sha256Hex(stored) || record.EventCount != 2 || record.LastSequence != chain[1].Sequence ||
		record.LastEventHash != chain[1].EventHash || record.Index != 0 || record.ObjectKey != key {
		t.Fatalf("adopted record = %+v", record)
	}
	if store.puts != puts || string(store.objects[key]) != string(stored) {
		t.Fatal("adoption wrote to the store")
	}
	// The export continues after the adopted orphan: the rest of the chain from index 1, linked to its last hash.
	rest, err := BuildSegments(f.TenantID, 1, record.LastEventHash, chain[2:], f.SegmentSize)
	if err != nil {
		t.Fatal(err)
	}
	index := &memoryIndex{records: []SegmentRecord{record}}
	for _, s := range rest {
		r, err := PutSegment(store, s, f.WindowEnd)
		if err != nil {
			t.Fatal(err)
		}
		index.records = append(index.records, r)
	}
	ctx := tenantCtx(t, f.TenantID, "", "")
	result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
	if err != nil || !result.OK || result.Events != 60 || result.Segments != len(index.records) {
		t.Fatalf("archive with the adopted orphan = %+v: %v", result, err)
	}
}

func TestExportRefusesNonPrefixOrphan(t *testing.T) {
	f := loadTrail(t)
	want, _ := firstSegment(t, f)
	relative, _ := want.RelativeKey()
	key, _ := want.ObjectKey()
	putRaw := func(t *testing.T, store *memoryStore, body []byte) {
		t.Helper()
		if err := store.Put(object.ObjectRef{TenantID: f.TenantID, Key: relative}, body); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		want Segment
		put  func(t *testing.T, store *memoryStore)
	}{
		{"another event", want, func(t *testing.T, store *memoryStore) {
			orphan := orphanOf(want, 2)
			orphan.Events[1].Outcome = "rewritten"
			if _, err := PutSegment(store, orphan, f.WindowEnd); err != nil {
				t.Fatal(err)
			}
		}},
		{"another previous hash", want, func(t *testing.T, store *memoryStore) {
			orphan := orphanOf(want, 2)
			orphan.PreviousHash = strings.Repeat("1", 64)
			if _, err := PutSegment(store, orphan, f.WindowEnd); err != nil {
				t.Fatal(err)
			}
		}},
		{"more events than want", orphanOf(want, 1), func(t *testing.T, store *memoryStore) {
			if _, err := PutSegment(store, orphanOf(want, 2), f.WindowEnd); err != nil {
				t.Fatal(err)
			}
		}},
		{"not json", want, func(t *testing.T, store *memoryStore) { putRaw(t, store, []byte("not a segment")) }},
		{"another header index", want, func(t *testing.T, store *memoryStore) {
			orphan := orphanOf(want, 2)
			orphan.Index = 5
			body, err := EncodeSegment(orphan)
			if err != nil {
				t.Fatal(err)
			}
			putRaw(t, store, body)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			store := newMemoryStore()
			c.put(t, store)
			before := append([]byte(nil), store.objects[key]...)
			puts := store.puts
			if _, err := putOrAdopt(store, c.want, f.WindowEnd); !errors.Is(err, ErrConflict) {
				t.Fatalf("non-prefix orphan accepted: %v", err)
			}
			if store.puts != puts || string(store.objects[key]) != string(before) {
				t.Fatal("the stored object changed")
			}
			// A plain conflict through PutSegment stays ErrConflict.
			if _, err := PutSegment(store, c.want, f.WindowEnd); !errors.Is(err, ErrConflict) {
				t.Fatalf("PutSegment over other bytes: %v", err)
			}
		})
	}
}
