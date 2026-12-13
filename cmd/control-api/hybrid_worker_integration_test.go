//go:build integration

package main

// (NT6) integration over PostgreSQL as the RLS-bound app role: the hybrid
// executor pulls an item through the data plane's real mTLS client over the control API's real
// data-plane listener and reports its result to NT7's real result route. The kinds it graded
// left with the data plane: the executor answers the item as failed invalid_item,
// control refuses it (404, terminal), the journal marks it rejected and control stores nothing.
// Package main because NT7 lives in internal/modules, which internal/exec may not import (
// test-only companion).

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid/executor"
)

// TestHybridExecutorRejectedEndToEnd: a pulled item (a pre-split dep.eval.grade item with its
// descriptor) ends rejected in the executor's journal, Handle reports "rejected", a redelivery
// is a duplicate, and control stores and audits no result.
func TestHybridExecutorRejectedEndToEnd(t *testing.T) {
	h := newHybridListener(t)
	h.register(t, tenantA, hyPlane)
	h.seedEvalItem(t, tenantA, hyPlane, "01920000-0000-8000-8000-000000000009")
	c, _ := h.client(t, tenantA, hyPlane)
	j, err := executor.OpenJournal(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	x, err := executor.New(executor.Config{TenantID: tenantA, DataplaneID: hyPlane, Journal: j,
		Reporter: &executor.HTTPReporter{Client: c, Endpoint: h.srv.URL, Backoff: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	items, err := h.puller(c, tenantA, hyPlane).Pull(t.Context())
	if err != nil || len(items) != 1 || items[0].Capability != "dep.eval.grade" {
		t.Fatalf("pull = %+v %v", items, err)
	}
	if got := x.Handle(t.Context(), items[0]); got != "rejected" {
		t.Fatalf("Handle = %q, want rejected", got)
	}
	if en, err := j.Get(items[0].ID); err != nil || en.State != "rejected" {
		t.Fatalf("journal %+v %v", en, err)
	}
	if got := x.Handle(t.Context(), items[0]); got != "duplicate" {
		t.Fatalf("redelivery = %q, want duplicate", got)
	}
	if results, audits := h.resultState(t); results != 0 || audits != 0 {
		t.Fatalf("control stored %d results, %d audit rows", results, audits)
	}
}
