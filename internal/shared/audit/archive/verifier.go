package archive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Result is the verifier outcome. BrokenAt names the first failing location as
// "segment:N" or "segment:N/event:SEQ"; it is empty only when OK.
type Result struct {
	OK       bool   `json:"ok"`
	BrokenAt string `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Segments int    `json:"segments"`
	// Expired counts segments whose object is gone after its retain_until (the segment sweep); not verified.
	Expired  int    `json:"expired,omitempty"`
	Events   int    `json:"events"`
	HeadHash string `json:"head_hash,omitempty"`
}

// Verifier independently re-derives the tenant hash chain from archived WORM objects.
// It trusts neither the object bytes (digest against the immutable index) nor the index
// (contiguous segment indices, cross-segment hash links, recomputed event hashes).
type Verifier struct {
	Index SegmentIndex
	Store object.ObjectStore
	Now   func() time.Time // zero: time.Now
	// Swept is the through_index of the tenant's segment sweep (SweptThrough); nil: no segment is expired.
	Swept func(ctx context.Context) (int64, error)
}

func broken(r Result, at, reason string) Result {
	r.OK, r.BrokenAt, r.Reason, r.HeadHash = false, at, reason, ""
	return r
}

// Verify checks every archived segment overlapping [from, to] for the caller's tenant.
// A cross-tenant request is ErrNotFound; tampering is reported in Result, not as error.
func (v Verifier) Verify(ctx context.Context, tenantID string, from, to time.Time) (Result, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenantID {
		return Result{}, ErrNotFound
	}
	if v.Index == nil || v.Store == nil {
		return Result{}, ErrUnavailable
	}
	if from.IsZero() || to.IsZero() || !from.Before(to) {
		return Result{}, ErrInvalid
	}
	records, err := v.Index.Segments(ctx, tenantID)
	if err != nil {
		return Result{}, err
	}
	now := time.Now().UTC()
	if v.Now != nil {
		now = v.Now().UTC()
	}
	var result Result
	swept, sweptRead := int64(-1), false
	// The index must be gap-free from segment 0; a removed row is a missing segment.
	for i, r := range records {
		if r.Index != int64(i) {
			return broken(result, fmt.Sprintf("segment:%d", i), "missing segment index"), nil
		}
	}
	for i, r := range records {
		if r.LastOccurredAt.Before(from) || r.FirstOccurredAt.After(to) {
			continue
		}
		expectedPrevious := zeroHash
		if i > 0 {
			expectedPrevious = records[i-1].LastEventHash
		}
		at := fmt.Sprintf("segment:%d", r.Index)
		if r.PreviousHash != expectedPrevious {
			return broken(result, at, "segment chain link mismatch"), nil
		}
		_, body, err := v.Store.Get(tenantID, r.ObjectKey)
		if errors.Is(err, object.ErrNotFound) {
			if r.RetainUntil.Before(now) { // swept after its retention: not tampering
				if !sweptRead && v.Swept != nil {
					if swept, err = v.Swept(ctx); err != nil {
						return Result{}, ErrUnavailable
					}
				}
				sweptRead = true
				if r.Index <= swept { // and the sweep recorded it: a legal hold or a removal by another party is not
					result.Expired++
					continue
				}
			}
			return broken(result, at, "missing segment object"), nil
		}
		if err != nil {
			return Result{}, ErrUnavailable
		}
		if sha256Hex(body) != r.SHA256 {
			return broken(result, at, "segment digest mismatch"), nil
		}
		var seg Segment
		if err := json.Unmarshal(body, &seg); err != nil {
			return broken(result, at, "segment unreadable"), nil
		}
		if seg.Format != SegmentFormat || seg.TenantID != tenantID || seg.Index != r.Index || seg.FirstSequence != r.FirstSequence ||
			seg.LastSequence != r.LastSequence || seg.PreviousHash != r.PreviousHash || seg.LastEventHash != r.LastEventHash ||
			len(seg.Events) != r.EventCount || len(seg.Events) == 0 {
			return broken(result, at, "segment header mismatch"), nil
		}
		previous := seg.PreviousHash
		var lastSequence int64
		for _, se := range seg.Events {
			eventAt := fmt.Sprintf("%s/event:%d", at, se.Sequence)
			if se.Sequence <= lastSequence {
				return broken(result, eventAt, "sequence out of order"), nil
			}
			lastSequence = se.Sequence
			if se.PreviousHash != previous {
				return broken(result, eventAt, "event chain link mismatch"), nil
			}
			e, err := se.AuditEvent(tenantID)
			if err != nil || audit.HashEvent(e, previous) != se.EventHash {
				return broken(result, eventAt, "event hash mismatch"), nil
			}
			previous = se.EventHash
			result.Events++
		}
		if seg.Events[0].Sequence != seg.FirstSequence || lastSequence != seg.LastSequence || previous != seg.LastEventHash {
			return broken(result, at, "segment header mismatch"), nil
		}
		result.Segments++
		result.HeadHash = previous
	}
	if result.Segments == 0 && result.Expired == 0 {
		return broken(result, "", "no archived segments in range"), nil
	}
	result.OK = true
	return result, nil
}
