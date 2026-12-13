// Operator kill console + recovery client.
//
// Reads/writes only the public wire shape of internal/shared/kill (engage;
// this change's recovery.go for view/acknowledge/re-enable; list.go for the list): POST /v1/kill,
// GET /v1/kill, GET /v1/kill/{id}, POST /v1/kill/{id}/ack, POST /v1/kill/{id}/reenable
// (api/openapi/fragments/p3-kill.yaml, api/openapi/fragments/p3-kill-recovery.yaml). Every
// field is presence-checked, never assumed -- a missing/malformed wire field fails closed
// to 'unavailable' rather than being silently zero-valued, matching this app's existing
// ui/lib/api/agents.ts convention.
//
// Recovery must never silently un-kill: reenable() always sends the operator's confirmed
// scope/scope_id (never inferred), and canReenable()/mismatch checks below are the same
// fail-closed rule the server enforces (spec "re-enable of a different scope fails
// closed") -- this module never lets the wizard submit a re-enable that does not match the
// kill it is showing.
//
// Neither /v1/kill nor its recovery routes are mounted in cmd/control-api yet (kill-switch
// gate evidence: "blocked_by: Host POST /v1/kill ... in a running process"). Until they
// are, every call below resolves 'not_entitled' against a real control-api instance --
// identical to an unmounted route 404ing like a disabled pack (P0 pack contract) -- and
// unit/e2e tests exercise only the mapping/validation functions and recorded fixtures
// (ui/e2e/fixtures/kill-one-agent.json), never a live endpoint. Recorded in evidence
// blocked_by.

import { apiFetch, serverTransport } from './transport';

export const KNOWN_SCOPES = ['agent_version', 'agent', 'tool', 'purpose', 'tenant'] as const;
export type KillScope = (typeof KNOWN_SCOPES)[number];

function isKnownScope(value: unknown): value is KillScope {
  return typeof value === 'string' && (KNOWN_SCOPES as readonly string[]).includes(value);
}

function asString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function asNullableString(value: unknown): string | null {
  return value === null ? null : asString(value);
}

function asNullableNumber(value: unknown): number | null {
  if (value === null) return null;
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** Wire shape of internal/shared/kill.KillRecord's public JSON fields (POST /v1/kill response). */
export interface KillRecordV1 {
  id?: unknown;
  tenant_id?: unknown;
  scope?: unknown;
  scope_id?: unknown;
  reason?: unknown;
  expires_at?: unknown;
  actor_principal_id?: unknown;
  created_at?: unknown;
}

/** Wire shape of internal/shared/kill.KillRecoveryViewV1 (spec public JSON). */
export interface KillRecoveryViewV1Wire {
  id?: unknown;
  scope?: unknown;
  scope_id?: unknown;
  reason?: unknown;
  expires_at?: unknown;
  ack_at?: unknown;
  reenabled_at?: unknown;
  mttk_ms?: unknown;
  audit_event_id?: unknown;
  status?: unknown;
}

/**
 * Recovery state -- trusted directly from the server's authoritative `status` field
 * (recoveryStatus in internal/shared/kill/recovery.go), never re-derived locally: only the
 * server knows the current wall-clock time needed to decide `expired`. 'invalid' is this
 * module's own fail-closed fallback for a missing/malformed wire value.
 */
export type RecoveryState = 'engaged' | 'acknowledged' | 'reenabled' | 'expired' | 'invalid';

const KNOWN_RECOVERY_STATES = ['engaged', 'acknowledged', 'reenabled', 'expired'] as const;

function isKnownRecoveryState(value: unknown): value is Exclude<RecoveryState, 'invalid'> {
  return typeof value === 'string' && (KNOWN_RECOVERY_STATES as readonly string[]).includes(value);
}

export interface RecoveryViewRow {
  id: string;
  scope: KillScope | 'unknown';
  scope_id: string;
  reason: string;
  expires_at: string | null;
  ack_at: string | null;
  reenabled_at: string | null;
  mttk_ms: number | null;
  audit_event_id: string;
  state: RecoveryState;
}

/**
 * Maps a raw KillRecoveryViewV1 wire object to a display-honest row. Presence-checked:
 * a missing/malformed id, scope, scope_id, or an unrecognized status fails closed to state
 * 'invalid' -- the RecoveryWizard must never offer acknowledge/re-enable for an 'invalid'
 * row. `state` is read directly from the wire `status` field (never re-derived from
 * expires_at/ack_at/reenabled_at here): only the server knows "now" against which
 * expired is decided.
 */
export function toRecoveryView(raw: KillRecoveryViewV1Wire | null | undefined): RecoveryViewRow {
  const id = asString(raw?.id) ?? '';
  const scopeRaw = raw?.scope;
  const scope: KillScope | 'unknown' = isKnownScope(scopeRaw) ? scopeRaw : 'unknown';
  const scope_id = asString(raw?.scope_id) ?? '';
  const reason = asString(raw?.reason) ?? '';
  const expires_at = asNullableString(raw?.expires_at);
  const ack_at = asNullableString(raw?.ack_at);
  const reenabled_at = asNullableString(raw?.reenabled_at) ?? null;
  const mttk_ms = asNullableNumber(raw?.mttk_ms);
  const audit_event_id = asString(raw?.audit_event_id) ?? '';

  const statusRaw = raw?.status;
  let state: RecoveryState = 'invalid';
  if (id && scope !== 'unknown' && scope_id && isKnownRecoveryState(statusRaw)) {
    state = statusRaw;
  }

  return { id, scope, scope_id, reason, expires_at, ack_at, reenabled_at, mttk_ms, audit_event_id, state };
}

/**
 * The single choke point the recovery wizard must call before submitting a re-enable:
 * mirrors the server's fail-closed scope/scope_id confirmation (spec "re-enable of a
 * different scope fails closed"). Returns false for anything but an exact match against
 * an acknowledged, not-yet-reenabled row -- including a missing confirmation, a row that
 * is not yet acknowledged, or one already re-enabled.
 */
export function canReenable(row: RecoveryViewRow, confirmScope: string, confirmScopeId: string): boolean {
  return row.state === 'acknowledged' && confirmScope === row.scope && confirmScopeId === row.scope_id;
}

export type KillApiResult<T> =
  | { status: 'ok'; data: T }
  | { status: 'unauthorized' }
  | { status: 'not_entitled' }
  | { status: 'invalid'; message: string }
  | { status: 'forbidden' }
  | { status: 'conflict' }
  | { status: 'unavailable' };

// in the browser the same-origin /v1 path through apiFetch (session cookie and
// CSRF double-submit); on the server the server transport with the operator role.
async function callKill<T>(path: string, init: RequestInit, decode: (raw: unknown) => T | null): Promise<KillApiResult<T>> {
  let base = '';
  let identity: Record<string, string> = {};
  if (typeof window === 'undefined') {
    const transport = await serverTransport('operator');
    if (transport.status !== 'ok') return transport;
    base = transport.base;
    identity = transport.headers;
  }
  try {
    // the kill handler authorizes every call, GET included, only with a well-formed
    // Idempotency-Key (internal/shared/kill/http.go authorize); one fresh key per call.
    const response = await apiFetch(base + path, {
      ...init,
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newKillKey(), ...identity, ...(init.headers as Record<string, string> | undefined) },
    });
    if (response.status === 401) return { status: 'unauthorized' };
    // An unmounted route (today's honest state, see module doc) and a disabled pack are
    // indistinguishable 404s per the P0 pack contract.
    if (response.status === 404) return { status: 'not_entitled' };
    if (response.status === 409) return { status: 'conflict' };
    // a 403 is the role (kill needs operator or admin), shown with the shared copy.
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 400 || response.status === 412) {
      const body = (await safeJson(response)) as { message?: unknown } | null;
      return { status: 'invalid', message: asString(body?.message) ?? 'request rejected' };
    }
    if (!response.ok) return { status: 'unavailable' };
    const body = await safeJson(response);
    const data = decode(body);
    if (data === null) return { status: 'unavailable' };
    return { status: 'ok', data };
  } catch {
    return { status: 'unavailable' };
  }
}

function newKillKey(): string {
  const random = typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `ui-kill-${random}`;
}

async function safeJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

/** GET /v1/kill/{id}: current recovery state for the console/wizard. */
export function fetchKillRecovery(id: string): Promise<KillApiResult<RecoveryViewRow>> {
  return callKill(`/v1/kill/${encodeURIComponent(id)}`, { method: 'GET' }, (raw) => {
    const row = toRecoveryView(raw as KillRecoveryViewV1Wire);
    return row.state === 'invalid' ? null : row;
  });
}

/** One page of GET /v1/kill: rows in the server's order (newest first) and the cursor of the next page, if any. */
export interface KillListPage {
  rows: RecoveryViewRow[];
  nextCursor: string | null;
}

/**
 * GET /v1/kill: the tenant's kills, newest first, 50 a page; `cursor` is the
 * previous page's next_cursor. Each item is the object GET /v1/kill/{id} returns and goes
 * through the same presence check: a row that fails it keeps state 'invalid' (the wizard
 * offers no action for it) and a row without an id is dropped. A body that is not
 * {items: [...]} is 'unavailable'.
 */
export function fetchKills(cursor?: string, status?: 'engaged' | 'acknowledged'): Promise<KillApiResult<KillListPage>> {
  const params = new URLSearchParams();
  if (status) params.set('status', status);
  if (cursor) params.set('cursor', cursor);
  const query = params.size > 0 ? `?${params.toString()}` : '';
  return callKill(`/v1/kill${query}`, { method: 'GET' }, (raw) => {
    const body = raw as { items?: unknown; next_cursor?: unknown } | null;
    if (body === null || typeof body !== 'object' || !Array.isArray(body.items)) return null;
    const rows = body.items.map((item) => toRecoveryView(item as KillRecoveryViewV1Wire)).filter((row) => row.id !== '');
    return { rows, nextCursor: asString(body.next_cursor) || null };
  });
}

const STATE_RANK: Record<RecoveryState, number> = { engaged: 0, acknowledged: 1, reenabled: 2, expired: 2, invalid: 3 };

/**
 * The console's order: kills still denying calls first (engaged, then acknowledged), then the
 * finished ones (re-enabled and expired); inside each group the given order is kept (the
 * server's, newest first). `first` is the id a link named: that kill leads. One row per id.
 */
export function orderKills(rows: readonly RecoveryViewRow[], first = ''): RecoveryViewRow[] {
  const unique = rows.filter((row, index) => rows.findIndex((other) => other.id === row.id) === index);
  const rank = (row: RecoveryViewRow) => (first !== '' && row.id === first ? -1 : STATE_RANK[row.state]);
  return unique.sort((a, b) => rank(a) - rank(b));
}

/** POST /v1/kill/{id}/ack: required before re-enable; idempotent, never 409. */
export function acknowledgeKill(id: string): Promise<KillApiResult<RecoveryViewRow>> {
  return callKill(`/v1/kill/${encodeURIComponent(id)}/ack`, { method: 'POST', body: '{}' }, (raw) => {
    const row = toRecoveryView(raw as KillRecoveryViewV1Wire);
    return row.state === 'invalid' ? null : row;
  });
}

/**
 * POST /v1/kill/{id}/reenable. scope/scope_id are the operator's confirmed values, always
 * sent explicitly -- callers must have already checked canReenable() against the row being
 * shown; this function does not re-derive or infer them.
 */
export function reenableKill(id: string, scope: string, scopeId: string, evidence?: string): Promise<KillApiResult<RecoveryViewRow>> {
  const body: Record<string, string> = { scope, scope_id: scopeId };
  if (evidence) body.evidence = evidence;
  return callKill(`/v1/kill/${encodeURIComponent(id)}/reenable`, { method: 'POST', body: JSON.stringify(body) }, (raw) => {
    const row = toRecoveryView(raw as KillRecoveryViewV1Wire);
    return row.state === 'invalid' ? null : row;
  });
}

/** Wire shape presence-check for the engage response (POST /v1/kill), used by KillConsole. */
export function toKillRecord(raw: KillRecordV1 | null | undefined): { id: string; scope: KillScope | 'unknown'; scope_id: string; reason: string } | null {
  const id = asString(raw?.id);
  const scopeRaw = raw?.scope;
  const scope_id = asString(raw?.scope_id);
  const reason = asString(raw?.reason);
  if (!id || !scope_id || reason === null) return null;
  return { id, scope: isKnownScope(scopeRaw) ? scopeRaw : 'unknown', scope_id, reason };
}

/** POST /v1/kill: engage a scoped kill (scope, scope_id, reason, optional expires_at). */
export function engageKill(scope: string, scopeId: string, reason: string, expiresAt?: string): Promise<KillApiResult<{ id: string; scope: KillScope | 'unknown'; scope_id: string; reason: string }>> {
  const body: Record<string, string> = { scope, scope_id: scopeId, reason };
  if (expiresAt) body.expires_at = expiresAt;
  return callKill('/v1/kill', { method: 'POST', body: JSON.stringify(body) }, (raw) => toKillRecord(raw as KillRecordV1));
}
