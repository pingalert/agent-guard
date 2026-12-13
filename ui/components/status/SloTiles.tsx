/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/status.spec.ts).
//
// customer status/SLO page tiles. Renders only the six golden signals the
// backend (internal/shared/statuspage.PageV1, api/openapi/fragments/cx-status.yaml)
// defines: request_rate, error_rate, latency, saturation, dependency_readiness,
// outbox_backlog -- the same closed set NAMED_SIGNALS below mirrors byte-for-byte.
//
// Every wire field is presence-checked, never assumed (this app's existing
// ui/lib/api/agents.ts and ui/lib/api/kill.ts convention): toTileView fails closed to an
// 'unknown' tile on a missing, malformed, or unrecognized signal/status, exactly like the
// Go handler's own tileFor (internal/shared/statuspage/http.go) fails closed on a reading
// it cannot trust.
//
// SLA/ROI-copy rejection (spec "reject ... unsupported SLA/ROI copy") is structural on
// this side too, mirroring the Go handler's design: LABELS and VALUE_FORMATTERS below are
// fixed, hardcoded copy keyed by signal name -- this component never renders the wire
// body's own `unit` string, nor its raw `as_of` string, directly.
// There is no channel through which a compromised or misconfigured backend could inject
// SLA/ROI/marketing copy, or any other free text, into this page; only a value number, a
// status enum, and a timestamp this code validates and re-derives itself ever come from
// the wire. The SCOPES copy that names where each reading comes from is fixed the same way
//: control-api measures five signals itself over the last minute, and outbox
// backlog is one install-wide count. With a fleet Prometheus configured the wire may carry
// scope: 'fleet' on an ok tile; only that exact literal is honoured, and it selects the fixed FLEET_SCOPE copy
// below -- no wire string is ever rendered.

export const NAMED_SIGNALS = [
  'request_rate',
  'error_rate',
  'latency',
  'saturation',
  'dependency_readiness',
  'outbox_backlog',
] as const;
export type NamedSignal = (typeof NAMED_SIGNALS)[number];

const KNOWN_STATUSES = ['ok', 'degraded', 'unknown'] as const;
export type TileStatus = (typeof KNOWN_STATUSES)[number];

/** Fixed, reviewed copy -- never sourced from the wire. */
const LABELS: Record<NamedSignal, string> = {
  request_rate: 'Request rate',
  error_rate: 'Error rate',
  latency: 'Latency (p99)',
  saturation: 'Saturation',
  dependency_readiness: 'Dependency readiness',
  outbox_backlog: 'Outbox backlog',
};

/** Fixed, reviewed source scope of each signal -- never sourced from the wire. */
export const SCOPES: Record<NamedSignal, string> = {
  request_rate: 'Measured by this server over the last minute',
  error_rate: 'Measured by this server over the last minute',
  latency: 'Measured by this server over the last minute',
  saturation: 'Measured by this server over the last minute',
  dependency_readiness: 'Measured by this server over the last minute',
  outbox_backlog: 'Install-wide',
};

/** Fixed, reviewed scope of a tile the server marked 'fleet': Prometheus over every replica, 5m rate windows. */
export const FLEET_SCOPE = 'Measured across all replicas over the last 5 minutes';

/**
 * Fixed, reviewed value formatters -- never sourced from the wire's own `unit` field.
 *
 * error_rate and saturation arrive from the wire as ratios in [0,1]
 * (internal/shared/statuspage/http.go signalUnit: both "ratio"), but were previously
 * rendered with a bare "% of ..." label suffixed onto the raw ratio number (e.g. a true
 * 5% error rate, wire value 0.05, rendered as "0.05 % of requests") -- understating both
 * by 100x on a public page, which is itself an unsupported/invented availability claim.
 * Percent-shaped signals are now explicitly scaled by formatPercent below; every other
 * signal renders its raw value with its own fixed unit suffix, matching the wire's own
 * (non-ratio) unit.
 */
const VALUE_FORMATTERS: Record<NamedSignal, (value: number) => string> = {
  request_rate: (v) => `${Number(v.toFixed(2))} req/s`,
  error_rate: (v) => `${formatPercent(v)} of requests`,
  latency: (v) => `${Number((v * 1000).toFixed(1))} ms`,
  saturation: (v) => `${formatPercent(v)} of capacity`,
  dependency_readiness: (v) => `${formatPercent(v)} ready`,
  outbox_backlog: (v) => `${v} events`,
};

/** Renders a [0,1] ratio as a percent string, e.g. 0.05 -> "5%", 1 -> "100%", 0 -> "0%". */
function formatPercent(ratio: number): string {
  return `${Number((ratio * 100).toFixed(2))}%`;
}

function isNamedSignal(value: unknown): value is NamedSignal {
  return typeof value === 'string' && (NAMED_SIGNALS as readonly string[]).includes(value);
}

function isKnownStatus(value: unknown): value is TileStatus {
  return typeof value === 'string' && (KNOWN_STATUSES as readonly string[]).includes(value);
}

/**
 * validRange mirrors internal/shared/statuspage/http.go's own validReading:
 * a rate/latency/backlog can never be negative, and a ratio-shaped signal
 * (error_rate, saturation, dependency_readiness) can never be outside [0,1]. An
 * out-of-range value is not a leak, but it is nonsensical on a public page, so it fails
 * closed to unknown here too -- defense in depth, independent of the server's own guard.
 */
function validRange(signal: NamedSignal, value: number): boolean {
  switch (signal) {
    case 'error_rate':
    case 'saturation':
    case 'dependency_readiness':
      return value >= 0 && value <= 1;
    case 'request_rate':
    case 'latency':
    case 'outbox_backlog':
      return value >= 0;
  }
}

function asFiniteNumber(signal: NamedSignal, value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return validRange(signal, value) ? value : null;
}

// Strict RFC3339 (the exact shape internal/shared/statuspage/http.go always emits via
// time.RFC3339Nano, UTC: a 'Z'-suffixed timestamp, optional fractional seconds, or an
// explicit +HH:MM/-HH:MM offset). This used to accept anything
// Date.parse could make sense of, which on Node's lenient V8 parser let free text such as
// "tenant acme-corp 1" or "Error: connection refused" reach the public page as if it were
// a freshness timestamp. A regex this strict cannot match arbitrary prose, closing that
// channel structurally rather than by trying to blocklist bad strings.
const RFC3339_STRICT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

function asIsoString(value: unknown): string | null {
  if (typeof value !== 'string' || !RFC3339_STRICT.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  // Never render the raw wire string, even though it already passed the strict regex
  // above -- only a value this code derives itself from the validated timestamp. This is
  // the same "no wire string ever reaches the render" rule this component already applies
  // to `unit` (see the file-level doc comment), now applied to `as_of` too.
  return new Date(ms).toISOString();
}

/** Wire shape of internal/shared/statuspage.Tile's public JSON fields. */
export interface TileV1Wire {
  signal?: unknown;
  status?: unknown;
  value?: unknown;
  unit?: unknown;
  as_of?: unknown;
  scope?: unknown;
}

/** Wire shape of internal/shared/statuspage.PageV1's public JSON fields. */
export interface StatusPageV1Wire {
  generated_at?: unknown;
  tiles?: unknown;
}

/** Presentation-ready view of one tile. Value/AsOf are null whenever the wire tile did not honestly carry one -- this view never fabricates either. */
export interface TileView {
  signal: NamedSignal;
  status: TileStatus;
  value: number | null;
  asOf: string | null;
  /** Present only as 'fleet': an ok tile the server measured fleet-wide. Absent: the signal's SCOPES copy. */
  scope?: 'fleet';
}

/**
 * Maps one raw wire tile to a TileView, failing closed to an 'unknown' tile with no
 * value/asOf whenever the signal is not one of the six named signals, the status is not
 * one of ok/degraded/unknown, or the value/as_of fields are the wrong type -- never
 * silently zero-valued.
 */
export function toTileView(wire: unknown): TileView | null {
  if (!wire || typeof wire !== 'object') return null;
  const w = wire as TileV1Wire;
  if (!isNamedSignal(w.signal)) return null;
  const status = isKnownStatus(w.status) ? w.status : 'unknown';
  // A tile is only ever presented as carrying a real reading when the server itself said
  // 'ok'. A malformed/absent value or as_of on any other status silently drops rather
  // than fabricating -- this mirrors the Go handler's own rule that only 'ok' tiles ever
  // carry a value on the wire, and defends the client even if a future/compromised
  // server relaxed that rule.
  const value = status === 'ok' ? asFiniteNumber(w.signal, w.value) : null;
  const asOf = status === 'ok' || status === 'degraded' ? asIsoString(w.as_of) : null;
  // An 'ok' tile whose value or as_of failed validation, or a 'degraded' tile whose as_of
  // failed validation, is itself malformed/untrustworthy -- fail the whole tile closed to
  // unknown rather than silently keeping a status the wire body did not actually earn.
  // The Go contract never emits an 'ok' or 'degraded' tile without a valid as_of (every
  // ok/degraded Tile carries one -- internal/shared/statuspage/http.go tileFor), so a
  // wire body claiming either status with an invalid/hostile as_of has already broken the
  // contract and cannot be trusted for its status either.
  const trusted =
    (status === 'ok' && value !== null && asOf !== null) ||
    (status === 'degraded' && asOf !== null) ||
    status === 'unknown';
  const fleet = trusted && status === 'ok' && w.scope === 'fleet' && w.signal !== 'outbox_backlog';
  return {
    signal: w.signal,
    status: trusted ? status : 'unknown',
    value: trusted ? value : null,
    asOf: trusted ? asOf : null,
    ...(fleet ? { scope: 'fleet' as const } : {}),
  };
}

/**
 * Builds the closed, ordered six-tile view from a raw wire page. Any tile in the wire
 * body whose signal is not one of the six named signals is silently ignored (defense in
 * depth: the Go handler never emits one, but this client never trusts that blindly). A
 * named signal absent from the wire body renders as an honest 'unknown' tile rather than
 * being dropped from the page (spec "render named signals" -- exactly six, always).
 */
export function toPageView(wire: unknown): TileView[] {
  const bySignal: Partial<Record<NamedSignal, TileView>> = {};
  if (wire && typeof wire === 'object') {
    const w = wire as StatusPageV1Wire;
    if (Array.isArray(w.tiles)) {
      for (const raw of w.tiles) {
        const view = toTileView(raw);
        if (view && !bySignal[view.signal]) bySignal[view.signal] = view;
      }
    }
  }
  return NAMED_SIGNALS.map((signal) => bySignal[signal] ?? { signal, status: 'unknown', value: null, asOf: null });
}

function formatValue(view: TileView): string {
  if (view.status !== 'ok' || view.value === null) return '—';
  return VALUE_FORMATTERS[view.signal](view.value);
}

function freshnessLabel(view: TileView): string {
  if (view.status === 'unknown' || view.asOf === null) return 'No current reading';
  return `As of ${view.asOf}`;
}

const STATUS_COPY: Record<TileStatus, string> = {
  ok: 'Operational',
  degraded: 'Degraded',
  unknown: 'Unavailable',
};

/**
 * Renders exactly the six named golden-signal tiles, in NAMED_SIGNALS order, always --
 * never more (an unrecognized signal from the wire cannot reach this component; toPageView
 * already filtered it), never fewer (a missing signal renders as its own honest
 * 'unknown' tile rather than being omitted).
 */
export function SloTiles({ tiles }: { tiles: TileView[] }) {
  const bySignal = new Map(tiles.map((t) => [t.signal, t] as const));
  return (
    <ul className="slo-tiles" aria-label="Status signals" data-testid="slo-tiles">
      {NAMED_SIGNALS.map((signal) => {
        const view = bySignal.get(signal) ?? { signal, status: 'unknown' as TileStatus, value: null, asOf: null };
        return (
          <li key={signal} className={`slo-tile slo-tile--${view.status}`} data-testid={`tile-${signal}`} data-signal={signal} data-status={view.status}>
            <span className="slo-tile-label">{LABELS[signal]}</span>
            <span className="slo-tile-scope" data-testid="tile-scope">{view.scope === 'fleet' ? FLEET_SCOPE : SCOPES[signal]}</span>
            <span className="slo-tile-status" data-testid="tile-status">{STATUS_COPY[view.status]}</span>
            <span className="slo-tile-value" data-testid="tile-value">{formatValue(view)}</span>
            <span className="slo-tile-freshness" data-testid="tile-freshness">{freshnessLabel(view)}</span>
          </li>
        );
      })}
    </ul>
  );
}
