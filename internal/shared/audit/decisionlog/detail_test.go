package decisionlog

import (
	"database/sql"
	"reflect"
	"testing"
)

// TestHistoryOfReadsTheStoredWindow: the stored history is returned in order with its run id;
// an entry outside the shape the gateway writes is left out, and no history is an empty list.
func TestHistoryOfReadsTheStoredWindow(t *testing.T) {
	if got := historyOf(sql.NullString{}); got == nil || len(got) != 0 {
		t.Fatalf("no history = %#v", got)
	}
	raw := `[{"seq":1,"tool":"kb.search","outcome":"allowed","taint_labels":[],"at":"2026-10-15T10:00:00Z","run_id":"01999999-0000-7000-8000-000000000001"},
		{"seq":2,"tool":"vault.read_secret","outcome":"denied","taint_labels":["secret-read","taint-truncated"],"at":"2026-10-15T10:01:00Z"},
		{"seq":3,"tool":"tool-invalid","outcome":"denied","taint_labels":[],"at":"2026-10-15T10:02:00Z"},
		{"seq":4,"tool":"Not A Tool","outcome":"allowed","taint_labels":[],"at":"2026-10-15T10:03:00Z"},
		{"seq":5,"tool":"kb.search","outcome":"weird","taint_labels":[],"at":"2026-10-15T10:03:00Z"},
		{"seq":6,"tool":"kb.search","outcome":"allowed","taint_labels":["BAD LABEL"],"at":"2026-10-15T10:03:00Z"},
		{"seq":7,"tool":"kb.search","outcome":"allowed","taint_labels":[],"at":"2026-10-15T10:03:00Z","run_id":"nope"}]`
	got := historyOf(sql.NullString{String: raw, Valid: true})
	var seqs []int
	for _, e := range got {
		seqs = append(seqs, e.Seq)
	}
	if !reflect.DeepEqual(seqs, []int{1, 2, 3}) {
		t.Fatalf("kept seqs %v", seqs)
	}
	if got[0].RunID == nil || *got[0].RunID != "01999999-0000-7000-8000-000000000001" || got[1].RunID != nil || got[1].TaintLabels[0] != "secret-read" {
		t.Fatalf("entries %+v", got)
	}
	if bad := historyOf(sql.NullString{String: `{"not":"a list"}`, Valid: true}); len(bad) != 0 {
		t.Fatalf("malformed = %v", bad)
	}
}

// TestChainDiagnosticsOfIsAllOrNothing: the detail route returns a stored list only when every entry
// is a link and the whole list is one ValidChainDiagnostics accepts; anything else, and NULL, is [] (never null,
// never part of a list).
func TestChainDiagnosticsOfIsAllOrNothing(t *testing.T) {
	const good = `[{"position":0,"kind":"root","id":"01999999-0000-7000-8000-00000000d0a0","result":"ok"},` +
		`{"position":1,"kind":"agent","id":"01999999-0000-7000-8000-00000000d0f1","result":"ok"},` +
		`{"position":2,"kind":"peer_call","id":"01999999-0000-7000-8000-00000000d0c1","result":"tier","have_tier":"internal","need_tier":"prod-write"}]`
	got := chainDiagnosticsOf(sql.NullString{String: good, Valid: true})
	want := []ChainLink{{Position: 0, Kind: "root", ID: "01999999-0000-7000-8000-00000000d0a0", Result: "ok"},
		{Position: 1, Kind: "agent", ID: "01999999-0000-7000-8000-00000000d0f1", Result: "ok"},
		{Position: 2, Kind: "peer_call", ID: "01999999-0000-7000-8000-00000000d0c1", Result: "tier", HaveTier: "internal", NeedTier: "prod-write"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("good list = %+v", got)
	}
	for name, raw := range map[string]sql.NullString{
		"null": {},
		// The first two entries alone would be a valid list (an agent that is not live): one entry that is not a
		// link must hide all of it, not only itself.
		"a last entry that is not a link": {String: `[{"position":0,"kind":"root","id":"01999999-0000-7000-8000-00000000d0a0","result":"ok"},` +
			`{"position":1,"kind":"agent","id":"01999999-0000-7000-8000-00000000d0f1","result":"not_live"},{"position":"two","kind":"agent","result":"ok"}]`, Valid: true},
		"a middle entry that is not a link": {String: `[{"position":0,"kind":"root","id":"01999999-0000-7000-8000-00000000d0a0","result":"ok"},7,` +
			`{"position":1,"kind":"agent","id":"01999999-0000-7000-8000-00000000d0f1","result":"not_live"}]`, Valid: true},
		"a result not allowed for its kind": {String: `[{"position":0,"kind":"root","id":"01999999-0000-7000-8000-00000000d0a0","result":"tier","need_tier":"internal"}]`, Valid: true},
		"an unknown result":                 {String: `[{"position":0,"kind":"root","result":"ok"},{"position":1,"kind":"agent","result":"gone"}]`, Valid: true},
		"not a list":                        {String: `{"position":0,"kind":"root","result":"is_agent"}`, Valid: true},
		"empty list":                        {String: `[]`, Valid: true},
		"not json":                          {String: `[{`, Valid: true},
	} {
		got := chainDiagnosticsOf(raw)
		if got == nil || len(got) != 0 {
			t.Errorf("%s: %+v, want []", name, got)
		}
	}
}
