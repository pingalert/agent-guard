// Agent registry inventory client and origin-honest mapping.
//
// Reads only the public wire shape of internal/modules/governance/agent.Agent
//: {id, tenant_id, name, origin, attachment_mode,
// control_mode, observation_traces, sponsor_principal_id, version, created_at, updated_at}. `origin` and `attachment_mode` share one
// closed vocabulary for registry-sourced rows -- hosted|attached|protocol|
// external|discovered -- enforced server-side by
// internal/modules/governance/agent/service.go `oneOf(in.Origin,
// attachmentModes)`.
//
// `shadow` is an additional origin this change's inventory view adds for
// discovered/shadow connector rows sourced from the SaaS
// discovery pack (out of scope, no dependency here): it is never a value the
// live registry API can return for its own `origin` field.
//
// The AGP agent registry HTTP API is not mounted in control-api yet (see
// internal/modules/governance/agent/http.go: "It is not mounted in
// cmd/control-api by this change."). fetchInventory below types the real
// response shape so it is ready the moment it is mounted; until then it
// naturally resolves 'not_entitled' against any real control-api instance
// (an unmounted route 404s exactly like a disabled pack, per the P0 pack
// contract), and unit/e2e tests exercise the mapping and rendering only
// against the recorded fixture at ui/e2e/fixtures/inventory-origins.json,
// never a live endpoint. This absence is recorded in evidence blocked_by.
//
// Reuses, and never forks, the coverage/mode badge mapping
// (ui/lib/coverage/mapping.ts). Coverage percent table (copied verbatim from
// the Go CoveragePercent map, internal/exec/toolgw/observe, extended with shadow=0
// for this client only): hosted+enforce=100, attached+required=80, attached+off/
// optional=40, protocol=40, external=20, discovered=0, shadow=0.

import { serverTransport } from './transport';
import type { AgentCoverageInput } from '../coverage/mapping';
import { vendorForKind, type Vendor } from './vendors';

/** origin/attachment_mode share this closed vocabulary for registry-sourced rows. */
export const REGISTRY_ORIGINS = ['hosted', 'attached', 'protocol', 'external', 'discovered'] as const;
/** Shadow rows are sourced from the P6 discovery pack, never the P3 registry's own origin field. */
export const SHADOW_ORIGIN = 'shadow' as const;
export const KNOWN_ORIGINS = [...REGISTRY_ORIGINS, SHADOW_ORIGIN] as const;
export type KnownOrigin = (typeof KNOWN_ORIGINS)[number];
/** The mapped, display-facing origin: a known value, or 'unknown' for anything else (fail closed). */
export type InventoryOrigin = KnownOrigin | 'unknown';

/** Origins that expose no execute action. Closed set; 'unknown' is handled separately (also observe-only). */
const OBSERVE_ONLY_ORIGINS: ReadonlySet<string> = new Set<KnownOrigin>(['discovered', SHADOW_ORIGIN]);

/** Closed vocabulary the UI knows. An action the server sends that is not here (for example `qualify`) is never mapped, so it renders nothing. */
export type InventoryAction = 'execute';

/** Wire shape of internal/modules/governance/agent.Agent's public JSON fields this UI reads. Every field is presence-checked, never assumed. */
export interface AgentRecordV1 {
  id?: unknown;
  name?: unknown;
  origin?: unknown;
  attachment_mode?: unknown;
  control_mode?: unknown;
  observation_traces?: unknown;
  /** Cross-vendor discovery: the connector's kind (aws_agent_registry, ...), and where the agent lives. */
  connector_kind?: unknown;
  kind?: unknown;
  region?: unknown;
  account?: unknown;
  account_id?: unknown;
}

export interface InventoryRowV1 {
  agent_id: string;
  name: string;
  /** Honest origin: one of KNOWN_ORIGINS, or 'unknown' when the wire value is missing/unrecognized. Never inferred. */
  origin: InventoryOrigin;
  /** Raw wire value, echoed for display only; may legitimately differ from `origin` for shadow rows (see module doc). */
  attachment_mode: string;
  control_mode: string;
  observation_traces: string;
  /** Registry input handed to the reused, unforked CX coverage badge (ui/components/agents/CoverageBadge.tsx). */
  coverage_input: AgentCoverageInput;
  /** Forced empty, structurally, for observe-only/unknown origin. Closed vocabulary: 'execute'. */
  available_actions: InventoryAction[];
  /** Discovery connector kind (empty when the row did not come from a connector); vendor is its badge, null for existing kinds. */
  source_kind: string;
  vendor: Vendor | null;
  region: string;
  account: string;
  /** the ids Execute needs, read by fetchInventory; absent until read. */
  action_ids?: AgentActionIds;
}

/** what the inventory's Execute action needs: the latest agent version (highest ordinal), or the reason there is none. */
export interface AgentActionIds {
  agent_version_id: string | null;
  version_ordinal: number | null;
  version_reason: string;
}

/** Run environments the agent registry accepts (internal/modules/governance/agent/model.go environments). */
export const RUN_ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp', 'airgap'] as const;
/** Run purpose pattern (internal/modules/governance/agent/service.go purpose). */
export const RUN_PURPOSE = /^[a-z][a-z0-9_.-]{0,63}$/;
/** The Execute form's starting values. */
export const EXECUTE_DEFAULT_PURPOSE = 'demo.run';
export const EXECUTE_DEFAULT_ENVIRONMENT = 'staging';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type Json = Record<string, unknown>;
const isObj = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown, re: RegExp): string | null => (typeof v === 'string' && re.test(v) ? v : null);

async function getJson(base: string, headers: Record<string, string>, path: string): Promise<unknown> {
  try {
    const response = await fetch(base + path, { cache: 'no-store', headers });
    return response.ok ? ((await response.json()) as unknown) : { __status: response.status };
  } catch {
    return null;
  }
}

function itemsOf(body: unknown): unknown[] | null {
  return isObj(body) && Array.isArray(body.items) ? body.items : null;
}

function readFailure(body: unknown, what: string): string {
  const status = isObj(body) && typeof body.__status === 'number' ? body.__status : 0;
  if (status === 403) return `Your role cannot read ${what}.`;
  if (status === 404) return `${what[0].toUpperCase()}${what.slice(1)} are not available.`;
  return `${what[0].toUpperCase()}${what.slice(1)} could not be read.`;
}

/** Reads the ids one inventory row's actions need; never throws. */
export async function readActionIds(base: string, headers: Record<string, string>, agentId: string): Promise<AgentActionIds> {
  const none: AgentActionIds = { agent_version_id: null, version_ordinal: null, version_reason: '' };
  if (!UUID.test(agentId)) return { ...none, version_reason: 'This agent has no registry id.' };
  const versionsBody = await getJson(base, headers, `/v1/agents/${agentId}/versions`);
  const versions = itemsOf(versionsBody);
  if (!versions) return { ...none, version_reason: readFailure(versionsBody, 'agent versions') };
  let latest: Json | null = null;
  for (const v of versions) {
    if (isObj(v) && str(v.id, UUID) && typeof v.ordinal === 'number' && (!latest || v.ordinal > (latest.ordinal as number))) latest = v;
  }
  if (!latest) return { ...none, version_reason: 'This agent has no version yet.' };
  return { agent_version_id: latest.id as string, version_ordinal: latest.ordinal as number, version_reason: '' };
}

function isKnownOrigin(value: unknown): value is KnownOrigin {
  return typeof value === 'string' && (KNOWN_ORIGINS as readonly string[]).includes(value);
}

function asDisplayString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/**
 * Maps one raw registry (or fixture) record to an origin-honest inventory
 * row. Presence-checked: never silently zero-values a missing field, and
 * fails closed to observe-only for anything outside the closed origin
 * vocabulary. This is the single choke point for the "discovered/shadow
 * expose no execute action" rule -- callers (InventoryList)
 * must render solely from `available_actions` here and
 * must never re-derive eligibility from the raw record themselves.
 */
export function toInventoryRow(raw: AgentRecordV1 | null | undefined): InventoryRowV1 {
  const originRaw = raw?.origin;
  const origin: InventoryOrigin = isKnownOrigin(originRaw) ? originRaw : 'unknown';
  const attachment_mode = asDisplayString(raw?.attachment_mode);
  const control_mode = asDisplayString(raw?.control_mode);
  const observation_traces = asDisplayString(raw?.observation_traces);
  const agent_id = asDisplayString(raw?.id);
  const name = asDisplayString(raw?.name);

  const observeOnly = origin === 'unknown' || OBSERVE_ONLY_ORIGINS.has(origin);

  // The CX coverage badge only recognizes the registry's 5-value attachment_mode
  // vocabulary (ui/lib/coverage/mapping.ts ATTACHMENT_MODES); it has no 'shadow'
  // bucket, and that mapping must not be forked to add one. A shadow row is, by
  // definition, unmediated with no SDK -- exactly the honest 0%/not_covered
  // bucket the table already assigns to 'discovered'. So a shadow-origin row's
  // coverage INPUT is pinned to attachment_mode: 'discovered' (reusing the
  // existing bucket verbatim); its own separate `origin` field above still says
  // 'shadow' for provenance and drives the action-gating below independently.
  const coverage_input: AgentCoverageInput = origin === SHADOW_ORIGIN
    ? { attachment_mode: 'discovered', control_mode: raw?.control_mode, observation_traces: raw?.observation_traces }
    : { attachment_mode: raw?.attachment_mode, control_mode: raw?.control_mode, observation_traces: raw?.observation_traces };

  const source_kind = asDisplayString(raw?.connector_kind) || asDisplayString(raw?.kind);
  const available_actions: InventoryAction[] = observeOnly ? [] : ['execute'];

  return {
    agent_id,
    name,
    origin,
    attachment_mode,
    control_mode,
    observation_traces,
    coverage_input,
    available_actions,
    source_kind,
    vendor: vendorForKind(source_kind)?.vendor ?? null,
    region: asDisplayString(raw?.region),
    account: asDisplayString(raw?.account) || asDisplayString(raw?.account_id),
  };
}

// --- Live HTTP client -------------------------------------------------
// Not exercised by unit/e2e tests (recorded fixtures only, per module doc
// above): the AGP agent registry HTTP API is not mounted in control-api yet.
// When it is, this calls GET /v1/agents on the control-api origin with the
// server transport (ui/lib/api/transport.ts).

export type InventoryResult =
  | { status: 'ok'; rows: InventoryRowV1[] }
  | { status: 'unauthorized' }
  | { status: 'forbidden' }
  | { status: 'not_entitled' }
  | { status: 'unavailable' };

export async function fetchInventory(): Promise<InventoryResult> {
  const transport = await serverTransport('auditor');
  if (transport.status !== 'ok') return transport;
  try {
    const response = await fetch(transport.base + '/v1/agents', { cache: 'no-store', headers: transport.headers });
    if (response.status === 401) return { status: 'unauthorized' };
    // a role without agent.manage is refused (403), which is not an outage.
    if (response.status === 403) return { status: 'forbidden' };
    // Disabled packs and an unmounted route are indistinguishable 404s (P0 pack contract);
    // this is also today's honest, literal state of this route (not mounted by any task yet).
    if (response.status === 404) return { status: 'not_entitled' };
    if (!response.ok) return { status: 'unavailable' };
    const body = (await response.json()) as unknown;
    const items = body && typeof body === 'object' && Array.isArray((body as { items?: unknown }).items)
      ? (body as { items: unknown[] }).items
      : [];
    const rows = items.map((item) => toInventoryRow(item as AgentRecordV1));
    // only rows that offer an action read their ids (observe-only rows never act).
    await Promise.all(rows.map(async (row) => {
      if (row.available_actions.length > 0) row.action_ids = await readActionIds(transport.base, transport.headers, row.agent_id);
    }));
    return { status: 'ok', rows };
  } catch {
    return { status: 'unavailable' };
  }
}
