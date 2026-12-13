// Package statuspage implements the public, tenant-free customer status/SLO page
//: GET /status renders exactly the six named golden signals -- request
// rate, error rate, latency, saturation, dependency readiness, and outbox backlog -- and
// nothing else (spec "Public GET /status renders only request rate, error rate, latency,
// saturation, dependency readiness, and outbox backlog"). No tenant identifier, no
// per-tenant data, no internal hostname/error/stack trace, and no unsupported SLA or ROI
// claim ever appears in its output (program invariant 15: "do not invent unpublished
// metrics, customer ROI, or 'we stop all prompt injection'").
//
// A missing or unparseable signal source fails closed to "unknown"; a signal whose
// reading is stale (older than staleAfter) or carries a future/invalid timestamp fails
// closed to "degraded"/"unknown" -- spec "Stale/missing sources render unknown or
// degraded; they never infer availability" -- rather than ever presenting a stale or
// partial reading as current. A degraded tile never carries its Value on the wire: only
// an "ok" tile does, so a stale number can never be mistaken for a current one.
//
// This package defines only the closed wire contract, the evaluation rule, and the
// Source interface a caller supplies. It does not itself read Prometheus/SRE internals and
// knows no metric name: internal/shared must not import internal/modules or internal/exec
// (program invariant 3). cmd/control-api composes the concrete Source from its own
// registry (status_metrics.go: saturation and outbox backlog; status_golden.go,:
// request rate, error rate, p99 latency and a self-probed dependency readiness), so every
// tile but outbox backlog is that server's own reading. With CONTROL_API_STATUS_PROMETHEUS_URL set
// (status_fleet.go) a tile whose fleet-wide Prometheus answer is fresh carries
// Scope "fleet"; every other tile keeps the per-server reading and no scope. This package
// is covered by fixture-backed Source implementations.
package statuspage

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Signal is one of the exactly six customer-facing golden signals this page may ever
// render. It is a closed set: nothing in this package can construct, marshal, or render
// a seventh signal -- PageV1.Tiles is a fixed-size [6]Tile array, and BuildPage below
// only ever looks up the six keys in NamedSignals, silently ignoring anything else a
// Source's Snapshot returns.
type Signal string

const (
	SignalRequestRate         Signal = "request_rate"
	SignalErrorRate           Signal = "error_rate"
	SignalLatency             Signal = "latency"
	SignalSaturation          Signal = "saturation"
	SignalDependencyReadiness Signal = "dependency_readiness"
	SignalOutboxBacklog       Signal = "outbox_backlog"
)

// NamedSignals is the fixed, ordered allowlist of every signal this page ever renders,
// in the exact order the spec names them. Nothing appends to this array at runtime.
var NamedSignals = [6]Signal{
	SignalRequestRate,
	SignalErrorRate,
	SignalLatency,
	SignalSaturation,
	SignalDependencyReadiness,
	SignalOutboxBacklog,
}

// signalUnit is the one, fixed unit label for each named signal. It is never sourced
// from a Reading -- Reading carries no free-text field at all -- so there is no channel
// through which a Source could inject SLA/ROI copy (or anything else) into the wire
// body's unit field.
var signalUnit = map[Signal]string{
	SignalRequestRate:         "requests_per_second",
	SignalErrorRate:           "ratio",
	SignalLatency:             "seconds_p99",
	SignalSaturation:          "ratio",
	SignalDependencyReadiness: "ready_ratio",
	SignalOutboxBacklog:       "count",
}

// Status is a tile's honest current state.
type Status string

const (
	// StatusOK is a fresh, present, parseable reading. Only an "ok" tile carries a Value.
	StatusOK Status = "ok"
	// StatusDegraded is a present reading that is stale (older than staleAfter). Never
	// carries a Value -- a degraded tile never presents its stale number as current.
	StatusDegraded Status = "degraded"
	// StatusUnknown is no reading at all, a reading the source marked unparseable, or a
	// reading whose timestamp cannot be trusted (zero or in the future). Never inferred
	// as available.
	StatusUnknown Status = "unknown"
)

// Scope says where a reading was measured. The only scope on the wire is ScopeFleet: a tile
// without one is the per-server (or install-wide, for outbox backlog) reading it always was.
// It is a closed value, never free text from a Source (see wireScope).
type Scope string

// ScopeFleet marks a reading measured across every control-api replica by Prometheus.
const ScopeFleet Scope = "fleet"

// Reading is one raw measurement for a signal, before this package applies freshness and
// evaluates it into a Tile. AsOf is the source's own timestamp for when the value was
// true, in the source's clock, never guessed by this package. OK false means the source
// itself could not produce a value (missing metric family, unparseable scrape, dependency
// probe never run, ...): that reading is unknown regardless of Value/AsOf.
type Reading struct {
	Value float64
	AsOf  time.Time
	OK    bool
	Scope Scope
}

// Source supplies the raw per-signal readings this page renders. Snapshot may return a
// map with any keys at all -- BuildPage consults only the six in NamedSignals and
// silently ignores everything else, so an unnamed signal key (or a key that looks like
// tenant data, e.g. "tenant_id") can never reach the wire body.
type Source interface {
	Snapshot(ctx context.Context) map[Signal]Reading
}

// SourceFunc adapts a plain function to Source, mirroring the net/http.HandlerFunc
// convention already used across this codebase (see internal/shared/telemetry/http.go).
type SourceFunc func(ctx context.Context) map[Signal]Reading

func (f SourceFunc) Snapshot(ctx context.Context) map[Signal]Reading { return f(ctx) }

// Tile is the public wire shape of one golden-signal tile. Value/Unit/AsOf are omitted
// (nil/empty) whenever there is nothing honest to report.
type Tile struct {
	Signal Signal   `json:"signal"`
	Status Status   `json:"status"`
	Value  *float64 `json:"value,omitempty"`
	Unit   string   `json:"unit,omitempty"`
	AsOf   *string  `json:"as_of,omitempty"` // RFC3339Nano UTC; nil when there is no reading at all
	Scope  Scope    `json:"scope,omitempty"` // "fleet" on an ok tile measured fleet-wide; absent otherwise
}

// wireScope lets only the closed ScopeFleet value reach the wire.
func wireScope(s Scope) Scope {
	if s == ScopeFleet {
		return ScopeFleet
	}
	return ""
}

// PageV1 is the exact, closed public JSON body of GET /status: the six named tiles, in
// NamedSignals order, and nothing else. No tenant identifier, no internal hostname, no
// error detail, no SLA/ROI field exists anywhere in this type or Tile.
type PageV1 struct {
	GeneratedAt string  `json:"generated_at"`
	Tiles       [6]Tile `json:"tiles"`
}

// DefaultStaleAfter is the conservative default freshness window this package assumes
// when a caller does not pass an explicit staleAfter. The spec names no exact number for
// this; this default is roughly a 4x margin over a typical P0 scrape interval
// (deploy/local/otel-collector.yaml) so one missed scrape degrades a tile without
// flapping it on every request. Callers with a different measured scrape/evidence
// interval should pass their own value rather than rely on this default.
const DefaultStaleAfter = 2 * time.Minute

// BuildPage evaluates readings into the closed six-tile page as of now, applying
// staleAfter (DefaultStaleAfter when staleAfter <= 0). Any key in readings outside
// NamedSignals is ignored, and never appears in the result.
func BuildPage(readings map[Signal]Reading, now time.Time, staleAfter time.Duration) PageV1 {
	if staleAfter <= 0 {
		staleAfter = DefaultStaleAfter
	}
	page := PageV1{GeneratedAt: now.UTC().Format(time.RFC3339Nano)}
	for i, sig := range NamedSignals {
		page.Tiles[i] = tileFor(sig, readings[sig], now, staleAfter)
	}
	return page
}

func tileFor(sig Signal, r Reading, now time.Time, staleAfter time.Duration) Tile {
	// Fails closed on: no reading (OK false), a zero timestamp (never set), a timestamp
	// claiming to be from the future (untrustworthy source clock), and a value this
	// package cannot trust as a real reading for sig at all (NaN/±Inf, or outside the
	// value's own sane range). None of these are ever presented
	// as a current or stale-but-known value: an untrustworthy Value taints the whole
	// reading, not just its number, so it collapses straight to unknown rather than a
	// "degraded" tile that still implies the source itself was coherent.
	if !r.OK || r.AsOf.IsZero() || r.AsOf.After(now) || !validReading(sig, r.Value) {
		return Tile{Signal: sig, Status: StatusUnknown}
	}
	asOf := r.AsOf.UTC().Format(time.RFC3339Nano)
	if now.Sub(r.AsOf) > staleAfter {
		return Tile{Signal: sig, Status: StatusDegraded, AsOf: &asOf}
	}
	v := r.Value
	return Tile{Signal: sig, Status: StatusOK, Value: &v, Unit: signalUnit[sig], AsOf: &asOf, Scope: wireScope(r.Scope)}
}

// validReading reports whether v is a number this package will ever present as sig's
// current value. NaN/±Inf are never valid for any signal (a public status page must
// never attempt to render "NaN" or "Infinity"; a realistic 0/0 error-ratio
// computation with no traffic produces exactly this). Beyond that, each signal has its
// own sane range: a rate, latency, or backlog can never be negative, and a ratio-shaped
// signal (error_rate, saturation, dependency_readiness) can never be outside [0,1] --
// an out-of-range value is not a leak, but it is nonsensical on a public
// page, so it fails closed exactly like an unparseable one.
func validReading(sig Signal, v float64) bool {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return false
	}
	switch sig {
	case SignalErrorRate, SignalSaturation, SignalDependencyReadiness:
		return v >= 0 && v <= 1
	case SignalRequestRate, SignalLatency, SignalOutboxBacklog:
		return v >= 0
	default:
		return false
	}
}

// encodePage marshals a page for the wire. It is a package-level variable (rather than a
// direct json.Marshal call) purely so http_test.go can simulate an encode failure that
// cannot occur through the normal Source path today -- tileFor's own validReading guard
// already keeps a NaN/Inf/out-of-range value out of every Tile it builds -- and so prove
// the 503 fallback below actually fires (the "encode failure" test), as
// defense in depth against a future field or path that bypasses tileFor.
var encodePage = json.Marshal

// writeError writes a minimal ErrorV1-shaped body -- api/openapi/fragments/cx-status.yaml
// documents 503 as {$ref: '#/components/schemas/ErrorV1'} -- matching the exact
// {code,message,request_id} convention already used across this codebase (consumed, not
// forked, from internal/shared/tenancy/http.go's own writeError; only the UUIDv7 source
// differs, reusing internal/shared/types.NewUUIDv7 rather than duplicating a second
// generator).
func writeError(w http.ResponseWriter, status int, code, message string) {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message, "request_id": requestID})
}

// Handler serves the public GET /status body. It never blocks on a human (program
// invariant 11): Snapshot is called once per request, against the request's own context
// (so a caller's timeout/cancellation is honored), and its result rendered immediately.
// now defaults to time.Now when nil, and is overridable for deterministic tests.
//
// Previously, an unencodable page (e.g. a NaN/Inf value reaching
// json.Encoder directly) silently produced a 200 with an empty body -- the encode error
// was discarded -- and a panicking Source aborted the connection with no response at all.
// Neither ever emitted the 503 api/openapi/fragments/cx-status.yaml documents. Both are
// fixed here: the page is encoded into a buffer first, and the body is written only after
// a successful encode; on any failure -- including one recover()ed from a panicking
// Source or BuildPage -- this handler writes a real 503 ErrorV1 body instead of a bare or
// empty response.
func Handler(source Source, now func() time.Time, staleAfter time.Duration) http.Handler {
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				// Nothing has been written yet at this point: Source.Snapshot, BuildPage,
				// and encodePage all run, and could all panic, strictly before the single
				// WriteHeader/Write pair below.
				writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "status page temporarily unavailable")
			}
		}()
		readings := source.Snapshot(r.Context())
		page := BuildPage(readings, now(), staleAfter)
		body, err := encodePage(page)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "status page temporarily unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}
