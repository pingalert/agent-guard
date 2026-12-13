// A2A coverage client and fail-closed mapping.
//
// Reads only the public wire shape of GET /v1/a2a/coverage
// (internal/modules/governance/a2a.Coverage): {total, enforce, observe,
// unknown, enforce_percent, items[{peer_call_id, caller_agent_id,
// callee_agent_id, capability, environment, trust_tier, chain_depth, mode,
// coverage_percent}]}. `mode` is the callee's registry control_mode
// (enforce|observe) or `unknown`; `coverage_percent` is the
// table value, or null when the registry fields are outside it. The server
// returns every live peer call (total == items.length).
//
// Every field is presence-checked. Anything that is missing, out of
// vocabulary, or internally inconsistent (counts that do not add up, a
// percent that does not match the counts) maps to status 'unknown' with no
// percent: the badge never rounds up or infers coverage it cannot verify.
//
// The A2A HTTP API is not mounted in cmd/control-api by this change, so
// against any real control-api the route 404s, which is indistinguishable
// from agp.a2a being off (P0 pack contract): fetchA2ACoverage resolves
// 'not_entitled' and the /a2a route renders notFound(). Unit and e2e tests
// use the recorded fixture ui/e2e/fixtures/a2a-coverage.json only.

import { serverTransport } from './transport';

export const TRUST_TIERS = ['untrusted', 'internal', 'prod-write'] as const;
export type TrustTier = (typeof TRUST_TIERS)[number];
export const HOP_MODES = ['enforce', 'observe', 'unknown'] as const;
export type HopMode = (typeof HOP_MODES)[number];

export type A2ACoverageStatus = 'enforced' | 'partial' | 'observe_only' | 'none' | 'unknown';
export type A2AModeLabel = 'enforce' | 'observe' | 'mixed' | 'none' | 'unknown';

export interface A2AHopV1 {
  peer_call_id: string;
  caller_agent_id: string;
  callee_agent_id: string;
  capability: string;
  environment: string;
  trust_tier: TrustTier;
  chain_depth: number;
  mode: HopMode;
  coverage_percent: number | null;
}

export interface A2ACoverageV1 {
  status: A2ACoverageStatus;
  mode_label: A2AModeLabel;
  total: number;
  enforce: number;
  observe: number;
  unknown: number;
  /** null when there are no live peer calls or the input could not be verified. */
  enforce_percent: number | null;
  items: A2AHopV1[];
}

const UNKNOWN: A2ACoverageV1 = {
  status: 'unknown', mode_label: 'unknown', total: 0, enforce: 0, observe: 0, unknown: 0, enforce_percent: null, items: [],
};

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isText(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function toHop(raw: unknown): A2AHopV1 | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const percent = r.coverage_percent;
  if (!isText(r.peer_call_id) || !isText(r.caller_agent_id) || !isText(r.callee_agent_id) || !isText(r.capability) || !isText(r.environment)) return null;
  if (typeof r.trust_tier !== 'string' || !(TRUST_TIERS as readonly string[]).includes(r.trust_tier)) return null;
  if (typeof r.mode !== 'string' || !(HOP_MODES as readonly string[]).includes(r.mode)) return null;
  if (!isCount(r.chain_depth) || r.chain_depth < 2 || r.chain_depth > 3) return null;
  if (percent !== null && !(isCount(percent) && percent <= 100)) return null;
  if (r.mode === 'unknown' && percent !== null) return null;
  return {
    peer_call_id: r.peer_call_id, caller_agent_id: r.caller_agent_id, callee_agent_id: r.callee_agent_id,
    capability: r.capability, environment: r.environment, trust_tier: r.trust_tier as TrustTier, chain_depth: r.chain_depth,
    mode: r.mode as HopMode, coverage_percent: percent as number | null,
  };
}

/** Maps the raw coverage body to a verified badge model; fails closed to 'unknown'. */
export function toA2ACoverage(raw: unknown): A2ACoverageV1 {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return UNKNOWN;
  const r = raw as Record<string, unknown>;
  const { total, enforce, observe, unknown } = r;
  if (!isCount(total) || !isCount(enforce) || !isCount(observe) || !isCount(unknown) || !Array.isArray(r.items)) return UNKNOWN;
  if (enforce + observe + unknown !== total || r.items.length !== total) return UNKNOWN;
  const expectedPercent = total === 0 ? null : Math.floor((enforce * 100) / total);
  if (r.enforce_percent !== expectedPercent) return UNKNOWN;
  const items: A2AHopV1[] = [];
  for (const item of r.items) {
    const hop = toHop(item);
    if (!hop) return UNKNOWN;
    items.push(hop);
  }
  const counted = (mode: HopMode) => items.filter((hop) => hop.mode === mode).length;
  if (counted('enforce') !== enforce || counted('observe') !== observe || counted('unknown') !== unknown) return UNKNOWN;

  let status: A2ACoverageStatus = 'partial';
  let mode_label: A2AModeLabel = 'mixed';
  if (total === 0) {
    status = 'none';
    mode_label = 'none';
  } else if (enforce === total) {
    status = 'enforced';
    mode_label = 'enforce';
  } else if (observe === total) {
    status = 'observe_only';
    mode_label = 'observe';
  }
  return { status, mode_label, total, enforce, observe, unknown, enforce_percent: expectedPercent, items };
}

// --- Live HTTP client -------------------------------------------------

export type A2ACoverageResult =
  | { status: 'ok'; coverage: A2ACoverageV1 }
  | { status: 'unauthorized' }
  | { status: 'not_entitled' }
  | { status: 'forbidden' }
  | { status: 'unavailable' };

export async function fetchA2ACoverage(): Promise<A2ACoverageResult> {
  const transport = await serverTransport('agent-owner');
  if (transport.status !== 'ok') return transport;
  try {
    const response = await fetch(transport.base + '/v1/a2a/coverage', { cache: 'no-store', headers: transport.headers });
    if (response.status === 401) return { status: 'unauthorized' };
    // agp.a2a off and an unmounted route are the same 404 (P0 pack contract).
    if (response.status === 404) return { status: 'not_entitled' };
    // a role without agent.manage is refused (403); that is not an outage.
    if (response.status === 403) return { status: 'forbidden' };
    if (!response.ok) return { status: 'unavailable' };
    return { status: 'ok', coverage: toA2ACoverage((await response.json()) as unknown) };
  } catch {
    return { status: 'unavailable' };
  }
}
