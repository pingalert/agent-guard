package statuspage

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var fixedNow = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

func healthySnapshot(asOf time.Time) map[Signal]Reading {
	return map[Signal]Reading{
		SignalRequestRate:         {Value: 42.5, AsOf: asOf, OK: true},
		SignalErrorRate:           {Value: 0.002, AsOf: asOf, OK: true},
		SignalLatency:             {Value: 0.180, AsOf: asOf, OK: true},
		SignalSaturation:          {Value: 0.35, AsOf: asOf, OK: true},
		SignalDependencyReadiness: {Value: 1, AsOf: asOf, OK: true},
		SignalOutboxBacklog:       {Value: 3, AsOf: asOf, OK: true},
	}
}

// TestOnlyNamedGoldenSignals asserts the spec/unit-test-required line "Reject unnamed
// signals ... or tenant data": a Source that returns extra keys -- an unnamed signal and
// a tenant-shaped key -- never leaks them onto the wire, and the wire body always
// contains exactly the six named tiles, never more, never fewer.
func TestOnlyNamedGoldenSignals(t *testing.T) {
	readings := healthySnapshot(fixedNow)
	readings[Signal("totally_unnamed_signal")] = Reading{Value: 999, AsOf: fixedNow, OK: true}
	readings[Signal("tenant_id")] = Reading{Value: 1, AsOf: fixedNow, OK: true}
	readings[Signal("internal_hostname")] = Reading{Value: 1, AsOf: fixedNow, OK: true}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	Handler(SourceFunc(func(context.Context) map[Signal]Reading { return readings }), func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var page PageV1
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(page.Tiles) != 6 {
		t.Fatalf("got %d tiles, want exactly 6", len(page.Tiles))
	}
	seen := map[Signal]bool{}
	for _, tile := range page.Tiles {
		seen[tile.Signal] = true
	}
	for _, sig := range NamedSignals {
		if !seen[sig] {
			t.Errorf("missing named signal %s in wire body", sig)
		}
	}
	// Byte-level check: the unnamed/tenant/hostname keys must never appear anywhere in
	// the raw wire body, not merely be absent from the typed decode.
	body := rec.Body.String()
	for _, forbidden := range []string{"totally_unnamed_signal", "tenant_id", "internal_hostname"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("forbidden key %q leaked into wire body: %s", forbidden, body)
		}
	}
}

// TestRejectsUnpublishedRoiCopy asserts the required line "reject ...
// unsupported SLA/ROI copy": a fully healthy page's entire wire body never contains any
// SLA percentage claim, ROI claim, or hosted/Copilot-control claim (no unsupported SLA or
// ROI claim; the platform's claim set excludes "Billed editions or unsupported
// availability/SLA percentages").
func TestRejectsUnpublishedRoiCopy(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	Handler(SourceFunc(func(context.Context) map[Signal]Reading { return healthySnapshot(fixedNow) }), func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)

	body := strings.ToLower(rec.Body.String())
	forbidden := []string{
		"roi", "return on investment", "sla", "guarantee", "guaranteed",
		"99.9%", "99.99%", "uptime guaranteed", "certified", "copilot control",
		"hosted control", "money back", "compensation",
	}
	for _, phrase := range forbidden {
		if strings.Contains(body, phrase) {
			t.Fatalf("forbidden SLA/ROI phrase %q found in wire body: %s", phrase, body)
		}
	}
}

// TestUnknownWhenSignalMissing covers spec "Stale/missing sources render unknown ...
// without inventing availability": a signal the Source never mentions renders unknown,
// with no fabricated value.
func TestUnknownWhenSignalMissing(t *testing.T) {
	readings := healthySnapshot(fixedNow)
	delete(readings, SignalOutboxBacklog)

	page := BuildPage(readings, fixedNow, time.Minute)
	tile := mustTile(t, page, SignalOutboxBacklog)
	if tile.Status != StatusUnknown {
		t.Fatalf("status = %s, want unknown", tile.Status)
	}
	if tile.Value != nil {
		t.Fatalf("unknown tile carries a Value: %v", *tile.Value)
	}
}

// TestUnknownWhenSourceMarksUnparseable covers a Source that explicitly could not parse
// its underlying scrape/probe (OK: false) even though it supplies a Value/AsOf -- that
// reading must still fail closed to unknown, never presented as current.
func TestUnknownWhenSourceMarksUnparseable(t *testing.T) {
	readings := map[Signal]Reading{
		SignalRequestRate: {Value: 123, AsOf: fixedNow, OK: false},
	}
	page := BuildPage(readings, fixedNow, time.Minute)
	tile := mustTile(t, page, SignalRequestRate)
	if tile.Status != StatusUnknown || tile.Value != nil {
		t.Fatalf("got status=%s value=%v, want unknown with no value", tile.Status, tile.Value)
	}
}

// TestDegradedWhenStale covers spec "Stale/missing sources render ... degraded ... they
// never infer availability": a reading older than staleAfter degrades and drops its
// Value (never presented as current) while still reporting AsOf (freshness).
func TestDegradedWhenStale(t *testing.T) {
	stale := fixedNow.Add(-10 * time.Minute)
	readings := healthySnapshot(fixedNow)
	readings[SignalLatency] = Reading{Value: 0.9, AsOf: stale, OK: true}

	page := BuildPage(readings, fixedNow, 2*time.Minute)
	tile := mustTile(t, page, SignalLatency)
	if tile.Status != StatusDegraded {
		t.Fatalf("status = %s, want degraded", tile.Status)
	}
	if tile.Value != nil {
		t.Fatalf("degraded tile carries a Value (presents stale data as current): %v", *tile.Value)
	}
	if tile.AsOf == nil || *tile.AsOf != stale.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("degraded tile must still report its true freshness, got %v", tile.AsOf)
	}
}

// TestNaNAndInfiniteValuesFailClosedToUnknown: a NaN or ±Inf
// reading is realistic (e.g. an error-ratio computed as 0/0 when there is no traffic yet)
// and must never reach an "ok" tile -- it fails closed to unknown exactly like an
// unparseable reading, rather than the pre-fix behavior of silently producing a page that
// could not even be encoded to JSON.
func TestNaNAndInfiniteValuesFailClosedToUnknown(t *testing.T) {
	cases := map[string]float64{
		"nan":     math.NaN(),
		"pos_inf": math.Inf(1),
		"neg_inf": math.Inf(-1),
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			readings := map[Signal]Reading{SignalErrorRate: {Value: v, AsOf: fixedNow, OK: true}}
			page := BuildPage(readings, fixedNow, time.Minute)
			tile := mustTile(t, page, SignalErrorRate)
			if tile.Status != StatusUnknown || tile.Value != nil {
				t.Fatalf("got status=%s value=%v, want unknown with no value", tile.Status, tile.Value)
			}
			// The page as a whole must still encode cleanly -- this is the actual root
			// cause of the pre-fix "200 with an empty body" bug: a NaN/Inf float used to
			// reach encoding/json unfiltered.
			if _, err := encodePage(page); err != nil {
				t.Fatalf("page containing a %s reading failed to encode: %v", name, err)
			}
		})
	}
}

// TestOutOfRangeAndNegativeValuesFailClosedToUnknown: a
// negative rate/latency/backlog, or a ratio outside [0,1], is nonsensical on a public
// page and must never be presented as "ok".
func TestOutOfRangeAndNegativeValuesFailClosedToUnknown(t *testing.T) {
	cases := []struct {
		name  string
		sig   Signal
		value float64
	}{
		{"negative_request_rate", SignalRequestRate, -1},
		{"negative_latency", SignalLatency, -0.001},
		{"negative_outbox_backlog", SignalOutboxBacklog, -1},
		{"negative_error_rate", SignalErrorRate, -0.01},
		{"error_rate_above_one", SignalErrorRate, 1.5},
		{"negative_saturation", SignalSaturation, -0.01},
		{"saturation_above_one", SignalSaturation, 1.01},
		{"dependency_readiness_above_one", SignalDependencyReadiness, 2},
		{"dependency_readiness_below_zero", SignalDependencyReadiness, -0.5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readings := map[Signal]Reading{tc.sig: {Value: tc.value, AsOf: fixedNow, OK: true}}
			page := BuildPage(readings, fixedNow, time.Minute)
			tile := mustTile(t, page, tc.sig)
			if tile.Status != StatusUnknown || tile.Value != nil {
				t.Fatalf("got status=%s value=%v, want unknown with no value", tile.Status, tile.Value)
			}
		})
	}

	// Boundary values are valid: exactly 0 and exactly 1 for a ratio, exactly 0 for a
	// rate/latency/backlog.
	boundaries := []struct {
		name  string
		sig   Signal
		value float64
	}{
		{"error_rate_zero", SignalErrorRate, 0},
		{"error_rate_one", SignalErrorRate, 1},
		{"saturation_zero", SignalSaturation, 0},
		{"saturation_one", SignalSaturation, 1},
		{"request_rate_zero", SignalRequestRate, 0},
		{"outbox_backlog_zero", SignalOutboxBacklog, 0},
	}
	for _, tc := range boundaries {
		t.Run(tc.name, func(t *testing.T) {
			readings := map[Signal]Reading{tc.sig: {Value: tc.value, AsOf: fixedNow, OK: true}}
			page := BuildPage(readings, fixedNow, time.Minute)
			tile := mustTile(t, page, tc.sig)
			if tile.Status != StatusOK || tile.Value == nil || *tile.Value != tc.value {
				t.Fatalf("boundary value %v for %s: got status=%s value=%v, want ok with value %v", tc.value, tc.sig, tile.Status, tile.Value, tc.value)
			}
		})
	}
}

// TestStaleBoundaryIsExclusive covers a mutation survivor (`> staleAfter`
// mutated to `>=` was not killed): a reading exactly staleAfter old is still ok; one
// nanosecond older is degraded.
func TestStaleBoundaryIsExclusive(t *testing.T) {
	const staleAfter = 2 * time.Minute

	atBoundary := fixedNow.Add(-staleAfter)
	readings := map[Signal]Reading{SignalRequestRate: {Value: 5, AsOf: atBoundary, OK: true}}
	page := BuildPage(readings, fixedNow, staleAfter)
	tile := mustTile(t, page, SignalRequestRate)
	if tile.Status != StatusOK || tile.Value == nil {
		t.Fatalf("exactly at staleAfter: got status=%s, want ok (boundary is exclusive)", tile.Status)
	}

	justOverBoundary := atBoundary.Add(-time.Nanosecond)
	readings = map[Signal]Reading{SignalRequestRate: {Value: 5, AsOf: justOverBoundary, OK: true}}
	page = BuildPage(readings, fixedNow, staleAfter)
	tile = mustTile(t, page, SignalRequestRate)
	if tile.Status != StatusDegraded {
		t.Fatalf("one ns past staleAfter: got status=%s, want degraded", tile.Status)
	}
}

// TestDefaultStaleAfterFallback covers a mutation survivor (the
// staleAfter<=0 -> DefaultStaleAfter fallback was untested): BuildPage falls back to
// DefaultStaleAfter for a zero or negative staleAfter, rather than treating every reading
// as immediately stale (a zero duration would otherwise degrade everything).
func TestDefaultStaleAfterFallback(t *testing.T) {
	for _, staleAfter := range []time.Duration{0, -time.Second} {
		readings := map[Signal]Reading{SignalRequestRate: {Value: 5, AsOf: fixedNow.Add(-time.Minute), OK: true}}
		page := BuildPage(readings, fixedNow, staleAfter)
		tile := mustTile(t, page, SignalRequestRate)
		if tile.Status != StatusOK {
			t.Fatalf("staleAfter=%v: got status=%s, want ok under DefaultStaleAfter (%v) fallback", staleAfter, tile.Status, DefaultStaleAfter)
		}
	}
}

// TestOkTileReportsFixedUnit covers a mutation survivor (the fixed Unit
// value was never asserted): every ok tile's Unit is exactly the package's own fixed
// label for that signal, never empty and never sourced from anywhere else.
func TestOkTileReportsFixedUnit(t *testing.T) {
	want := map[Signal]string{
		SignalRequestRate:         "requests_per_second",
		SignalErrorRate:           "ratio",
		SignalLatency:             "seconds_p99",
		SignalSaturation:          "ratio",
		SignalDependencyReadiness: "ready_ratio",
		SignalOutboxBacklog:       "count",
	}
	page := BuildPage(healthySnapshot(fixedNow), fixedNow, time.Minute)
	for _, sig := range NamedSignals {
		tile := mustTile(t, page, sig)
		if tile.Unit != want[sig] {
			t.Fatalf("%s: unit = %q, want %q", sig, tile.Unit, want[sig])
		}
	}
}

// TestHandlerSetsCacheControlNoStore covers a mutation survivor (the
// Cache-Control header was never asserted): the public status page must never be cached
// as if a stale snapshot were current.
func TestHandlerSetsCacheControlNoStore(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	Handler(SourceFunc(func(context.Context) map[Signal]Reading { return healthySnapshot(fixedNow) }), func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want %q", got, "no-store")
	}
}

// TestHandlerReturns503WhenEncodingFails: previously the
// handler discarded json.Encoder's error and silently returned 200 with an empty body.
// tileFor's own validReading guard (TestNaNAndInfiniteValuesFailClosedToUnknown) already
// keeps an unencodable value out of every Tile built through the normal Source path, so
// this simulates the encode failure directly via the package-level encodePage variable --
// defense in depth against a future field or path that bypasses tileFor.
func TestHandlerReturns503WhenEncodingFails(t *testing.T) {
	original := encodePage
	encodePage = func(any) ([]byte, error) { return nil, errors.New("simulated encode failure") }
	defer func() { encodePage = original }()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	Handler(SourceFunc(func(context.Context) map[Signal]Reading { return healthySnapshot(fixedNow) }), func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Body.Len() == 0 {
		t.Fatalf("503 response has an empty body, want an ErrorV1 body")
	}
	assertErrorV1Body(t, rec.Body.Bytes())
}

// TestHandlerRecoversSourcePanicTo503: previously a panicking
// Source aborted the connection with no response at all. It must instead produce the same
// honest 503 an unreachable dependency produces.
func TestHandlerRecoversSourcePanicTo503(t *testing.T) {
	panicky := SourceFunc(func(context.Context) map[Signal]Reading { panic("simulated source panic") })

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	Handler(panicky, func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	assertErrorV1Body(t, rec.Body.Bytes())
}

func assertErrorV1Body(t *testing.T, body []byte) {
	t.Helper()
	var decoded struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("503 body did not decode as ErrorV1-shaped JSON: %v (body: %s)", err, body)
	}
	if decoded.Code == "" || decoded.Message == "" || decoded.RequestID == "" {
		t.Fatalf("503 body missing code/message/request_id: %s", body)
	}
	if strings.Contains(strings.ToLower(decoded.Message), "panic") || strings.Contains(strings.ToLower(decoded.Message), "simulated") {
		t.Fatalf("503 message leaks internal detail: %q", decoded.Message)
	}
}

// TestFutureOrZeroTimestampFailsClosedToUnknown covers the QA "validators/guards fail
// closed on anything they cannot parse or classify" rule for this package's only two
// untrustworthy-timestamp shapes: a never-set (zero) AsOf, and a source clock claiming a
// reading from the future.
func TestFutureOrZeroTimestampFailsClosedToUnknown(t *testing.T) {
	cases := map[string]Reading{
		"zero_as_of":   {Value: 1, OK: true},
		"future_as_of": {Value: 1, AsOf: fixedNow.Add(time.Hour), OK: true},
	}
	for name, reading := range cases {
		t.Run(name, func(t *testing.T) {
			readings := map[Signal]Reading{SignalRequestRate: reading}
			page := BuildPage(readings, fixedNow, time.Minute)
			tile := mustTile(t, page, SignalRequestRate)
			if tile.Status != StatusUnknown || tile.Value != nil {
				t.Fatalf("got status=%s value=%v, want unknown with no value", tile.Status, tile.Value)
			}
		})
	}
}

// TestFreshnessIncludedForOkAndDegraded covers spec "Each tile includes source
// freshness": both an ok and a degraded tile carry AsOf; only unknown omits it (there is
// nothing honest to timestamp).
func TestFreshnessIncludedForOkAndDegraded(t *testing.T) {
	readings := healthySnapshot(fixedNow)
	page := BuildPage(readings, fixedNow, time.Minute)
	for _, sig := range NamedSignals {
		tile := mustTile(t, page, sig)
		if tile.Status != StatusOK {
			t.Fatalf("%s: status = %s, want ok", sig, tile.Status)
		}
		if tile.AsOf == nil {
			t.Fatalf("%s: ok tile missing freshness (as_of)", sig)
		}
		if tile.Value == nil {
			t.Fatalf("%s: ok tile missing value", sig)
		}
	}

	delete(readings, SignalSaturation)
	page = BuildPage(readings, fixedNow, time.Minute)
	unknownTile := mustTile(t, page, SignalSaturation)
	if unknownTile.AsOf != nil {
		t.Fatalf("unknown tile must not report a fabricated freshness, got %v", *unknownTile.AsOf)
	}
}

// TestNoTenantOrInternalDataInWireShape covers spec "no tenant identifiers, no
// per-tenant data, no internal hostnames/errors/stack traces": the wire body's key set
// is exactly the closed set this package defines, for every tile in every status.
func TestNoTenantOrInternalDataInWireShape(t *testing.T) {
	readings := healthySnapshot(fixedNow)
	// Force one of each status so every code path is exercised in the same marshal.
	delete(readings, SignalOutboxBacklog)                                                      // unknown
	readings[SignalSaturation] = Reading{Value: 0.5, AsOf: fixedNow.Add(-time.Hour), OK: true} // degraded

	page := BuildPage(readings, fixedNow, time.Minute)
	body, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for key := range decoded {
		if key != "generated_at" && key != "tiles" {
			t.Fatalf("unexpected top-level key %q in wire body", key)
		}
	}
	// "err" is deliberately excluded: this page's own legitimate "error_rate" signal name
	// contains it, and that is not a leak.
	forbiddenSubstrings := []string{"tenant", "hostname", "stack", "trace_id", "customer", "principal"}
	lower := strings.ToLower(string(body))
	for _, bad := range forbiddenSubstrings {
		if strings.Contains(lower, bad) {
			t.Fatalf("wire body contains forbidden substring %q: %s", bad, body)
		}
	}
}

// TestHandlerNeverBlocksBeyondRequestContext covers program invariant 11 ("HTTP handlers
// must not wait on humans") for this handler's own contract: Snapshot is called with the
// request's context, so a canceled/expired context is visible to the Source and the
// handler itself performs no independent waiting.
func TestHandlerNeverBlocksBeyondRequestContext(t *testing.T) {
	var gotDone <-chan struct{}
	source := SourceFunc(func(ctx context.Context) map[Signal]Reading {
		gotDone = ctx.Done()
		return healthySnapshot(fixedNow)
	})

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/status", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	Handler(source, func() time.Time { return fixedNow }, time.Minute).ServeHTTP(rec, req)
	cancel()

	select {
	case <-gotDone:
	default:
		t.Fatalf("Source was not given the request's own context")
	}
}

func mustTile(t *testing.T, page PageV1, sig Signal) Tile {
	t.Helper()
	for _, tile := range page.Tiles {
		if tile.Signal == sig {
			return tile
		}
	}
	t.Fatalf("no tile for signal %s", sig)
	return Tile{}
}

// TestScopeOnTheWire: only an ok tile read fleet-wide carries "scope":"fleet"; any other scope string, and
// any degraded or unknown tile, carries none.
func TestScopeOnTheWire(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Second)
	stale := now.Add(-time.Hour)
	for name, tc := range map[string]struct {
		r    Reading
		want string
	}{
		"ok fleet":       {Reading{Value: 1, AsOf: fresh, OK: true, Scope: ScopeFleet}, `"status":"ok","value":1,"unit":"requests_per_second","as_of":"2026-11-29T11:59:59Z","scope":"fleet"`},
		"ok no scope":    {Reading{Value: 1, AsOf: fresh, OK: true}, `"as_of":"2026-11-29T11:59:59Z"}`},
		"ok server":      {Reading{Value: 1, AsOf: fresh, OK: true, Scope: "server"}, `"as_of":"2026-11-29T11:59:59Z"}`},
		"ok free text":   {Reading{Value: 1, AsOf: fresh, OK: true, Scope: "tenant acme"}, `"as_of":"2026-11-29T11:59:59Z"}`},
		"degraded fleet": {Reading{Value: 1, AsOf: stale, OK: true, Scope: ScopeFleet}, `"status":"degraded"`},
		"unknown fleet":  {Reading{Value: 1, AsOf: fresh, OK: false, Scope: ScopeFleet}, `"status":"unknown"`},
	} {
		body, err := json.Marshal(BuildPage(map[Signal]Reading{SignalRequestRate: tc.r}, now, 0).Tiles[0])
		if err != nil || !strings.Contains(string(body), tc.want) {
			t.Fatalf("%s: %s (%v), want it to contain %s", name, body, err, tc.want)
		}
		if wantScope := tc.r.Scope == ScopeFleet && tc.r.OK && tc.r.AsOf == fresh; wantScope != strings.Contains(string(body), `"scope"`) {
			t.Fatalf("%s: scope presence wrong in %s", name, body)
		}
	}
}
