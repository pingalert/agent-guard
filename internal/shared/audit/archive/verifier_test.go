package archive

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type mutationFixture struct {
	SegmentIndex         int64  `json:"segment_index"`
	EventOffset          int    `json:"event_offset"`
	Field                string `json:"field"`
	Value                string `json:"value"`
	ExpectOK             bool   `json:"expect_ok"`
	ExpectBrokenAtPrefix string `json:"expect_broken_at_prefix"`
	ExpectBrokenAt       string `json:"expect_broken_at"`
	ExpectReason         string `json:"expect_reason"`
}

func TestHashSequenceVerification(t *testing.T) {
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)

	t.Run("intact trail verifies", func(t *testing.T) {
		store, index, segments := archiveFixture(t, f)
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || !result.OK || result.BrokenAt != "" || result.Events != 60 || result.Segments != len(segments) {
			t.Fatalf("intact result = %+v: %v", result, err)
		}
		if result.HeadHash != segments[len(segments)-1].LastEventHash {
			t.Fatalf("head hash %s", result.HeadHash)
		}
	})

	t.Run("mutated segment detected", func(t *testing.T) {
		var m mutationFixture
		loadJSON(t, "mutated-segment.json", &m)
		store, index, segments := archiveFixture(t, f)
		key, _ := segments[m.SegmentIndex].ObjectKey()
		var raw map[string]any
		if err := json.Unmarshal(store.objects[key], &raw); err != nil {
			t.Fatal(err)
		}
		raw["events"].([]any)[m.EventOffset].(map[string]any)[m.Field] = m.Value
		store.objects[key], _ = json.Marshal(raw)
		// An attacker who also rewrites the index digest still breaks the event hash chain.
		for i := range index.records {
			if index.records[i].Index == m.SegmentIndex {
				index.records[i].SHA256 = sha256Hex(store.objects[key])
			}
		}
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || result.OK != m.ExpectOK || !strings.HasPrefix(result.BrokenAt, m.ExpectBrokenAtPrefix) || result.Reason != m.ExpectReason {
			t.Fatalf("mutated result = %+v: %v", result, err)
		}
	})

	t.Run("digest mismatch detected", func(t *testing.T) {
		store, index, segments := archiveFixture(t, f)
		key, _ := segments[0].ObjectKey()
		store.objects[key] = append(store.objects[key], ' ')
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || result.OK || result.BrokenAt != "segment:0" || result.Reason != "segment digest mismatch" {
			t.Fatalf("digest result = %+v: %v", result, err)
		}
	})

	t.Run("missing segment detected", func(t *testing.T) {
		var m mutationFixture
		loadJSON(t, "missing-segment.json", &m)
		store, index, segments := archiveFixture(t, f)
		key, _ := segments[m.SegmentIndex].ObjectKey()
		delete(store.objects, key)
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || result.OK != m.ExpectOK || result.BrokenAt != m.ExpectBrokenAt || result.Reason != m.ExpectReason {
			t.Fatalf("missing result = %+v: %v", result, err)
		}
	})

	t.Run("segment and index row both removed", func(t *testing.T) {
		store, index, segments := archiveFixture(t, f)
		key, _ := segments[2].ObjectKey()
		delete(store.objects, key)
		index.records = append(index.records[:2], index.records[3:]...)
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || result.OK || result.BrokenAt != "segment:2" || result.Reason != "missing segment index" {
			t.Fatalf("gap result = %+v: %v", result, err)
		}
	})

	t.Run("reordered sequence detected", func(t *testing.T) {
		store, index, segments := archiveFixture(t, f)
		key, _ := segments[1].ObjectKey()
		var raw map[string]any
		_ = json.Unmarshal(store.objects[key], &raw)
		events := raw["events"].([]any)
		events[0], events[1] = events[1], events[0]
		store.objects[key], _ = json.Marshal(raw)
		index.records[1].SHA256 = sha256Hex(store.objects[key])
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.windowStart(), f.WindowEnd)
		if err != nil || result.OK || !strings.HasPrefix(result.BrokenAt, "segment:1/event:") {
			t.Fatalf("reorder result = %+v: %v", result, err)
		}
	})

	t.Run("empty range is not ok", func(t *testing.T) {
		store, index, _ := archiveFixture(t, f)
		result, err := (Verifier{Index: index, Store: store}).Verify(ctx, f.TenantID, f.WindowEnd.Add(time.Hour), f.WindowEnd.Add(2*time.Hour))
		if err != nil || result.OK || result.Reason != "no archived segments in range" {
			t.Fatalf("empty result = %+v: %v", result, err)
		}
	})
}
