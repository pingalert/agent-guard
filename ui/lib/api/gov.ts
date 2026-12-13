// one small client for the governance (AGP) pages. Server pages read through
// govRead (the server transport: the ag_session cookie in session mode, the local identity in
// the preview); browser forms write through govWrite (same-origin /v1 via apiFetch, which adds
// the CSRF double-submit). Every write carries a fresh Idempotency-Key "ui-<kind>-<uuid>" (the
// control API needs one on every write, cmd/control-api/bridge.go; keys never start with
// "hitl-" or "sod-" and never contain words such as token or secret). Bodies are read
// defensively: a missing field renders as a dash, never a guess. Error bodies are ErrorV1
// {code, message, request_id, details[]}; only fixed-vocabulary messages and reason codes are
// shown (see failureCopy).

import { apiFetch, serverTransport } from './transport';
import { forbiddenCopy } from '../access';
import { licenceRequired, type LicenceRequired } from './licence';

export type Json = Record<string, unknown>;

export type GovRead =
  | { status: 'ok'; body: unknown }
  | { status: 'unauthorized' }
  | { status: 'not_entitled' }
  | { status: 'not_found' }
  | { status: 'forbidden' }
  | { status: 'licence_required'; feature: string }
  | { status: 'invalid'; message: string; details: string[] }
  | { status: 'unavailable' };

// The control API's ErrorV1 messages are a fixed vocabulary; anything else is not shown.
const MESSAGE = /^[A-Za-z0-9 _.,:;'()/-]{1,200}$/;
const DETAIL = /^[a-z][a-z0-9_]{0,63}$/;

export const isObj = (v: unknown): v is Json => !!v && typeof v === 'object' && !Array.isArray(v);
export const text = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : '');
export const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const strings = (v: unknown): string[] => list(v).filter((x): x is string => typeof x === 'string');

/** The rows of a `{items: [...]}` body (objects only). */
export function itemsOf(body: unknown): Json[] {
  return isObj(body) ? list(body.items).filter(isObj) : [];
}

function errorParts(body: unknown): { code: string; message: string; details: string[] } {
  if (!isObj(body)) return { code: '', message: '', details: [] };
  return {
    code: typeof body.code === 'string' ? body.code : '',
    message: typeof body.message === 'string' && MESSAGE.test(body.message) ? body.message : '',
    details: strings(body.details).filter((d) => DETAIL.test(d)),
  };
}

async function safeJson(response: Response): Promise<unknown> {
  try {
    return (await response.json()) as unknown;
  } catch {
    return null;
  }
}

/** A fresh idempotency key for one action ("ui-<kind>-<uuid>"). */
export function newKey(kind: string): string {
  const random = typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return `ui-${kind}-${random}`;
}

/**
 * Server only: GET one control-API path. A 404 is "not_entitled" for a collection route (the
 * pack is off, the P0 pack contract) and "not_found" for an item route (item: true). keyed adds
 * an Idempotency-Key, which GET /v1/kill/{id} needs.
 */
export async function govRead(path: string, options: { item?: boolean; keyed?: boolean } = {}): Promise<GovRead> {
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return transport;
  try {
    const headers: Record<string, string> = { ...transport.headers };
    if (options.keyed) headers['Idempotency-Key'] = newKey('read');
    const response = await fetch(transport.base + path, { cache: 'no-store', headers });
    if (response.ok) return { status: 'ok', body: await safeJson(response) };
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) {
      const licence = licenceRequired(403, await safeJson(response));
      return licence ? { status: 'licence_required', feature: licence.feature } : { status: 'forbidden' };
    }
    if (response.status === 404) return options.item ? { status: 'not_found' } : { status: 'not_entitled' };
    if (response.status === 400 || response.status === 412) {
      const { message, details } = errorParts(await safeJson(response));
      return { status: 'invalid', message, details };
    }
    return { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

export type GovWrite =
  | { ok: true; status: number; body: Json }
  | { ok: false; status: number; code: string; message: string; details: string[]; licence?: LicenceRequired };

/**
 * Browser: one write (or a keyed GET) against the same-origin /v1 API. status 0 means the
 * request never got an answer.
 */
export async function govWrite(method: 'POST' | 'GET', path: string, kind: string, body?: unknown): Promise<GovWrite> {
  try {
    const headers: Record<string, string> = { 'Idempotency-Key': newKey(kind) };
    if (method === 'POST') headers['Content-Type'] = 'application/json';
    const response = await apiFetch(path, { method, headers, body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined });
    const parsed = await safeJson(response);
    if (response.ok) return { ok: true, status: response.status, body: isObj(parsed) ? parsed : {} };
    const licence = licenceRequired(response.status, parsed);
    return { ok: false, status: response.status, ...errorParts(parsed), ...(licence ? { licence } : {}) };
  } catch {
    return { ok: false, status: 0, code: '', message: '', details: [] };
  }
}

/** Browser: a plain GET (no key) returning the JSON body, or null on any failure. */
export async function govGet(path: string): Promise<unknown> {
  try {
    const response = await apiFetch(path, { method: 'GET' });
    return response.ok ? await safeJson(response) : null;
  } catch {
    return null;
  }
}

// The fixed reason codes some 403/409/412 answers carry in details[], in plain words.
const REASONS: Readonly<Record<string, string>> = {
  self_approval: 'You made this request, so a different person must decide it (self_approval).',
  conflicting_roles: 'Your role is not allowed on this side of the maker-checker pair for this kind (conflicting_roles).',
  break_glass_renewal_cap: 'The break-glass renewal cap is reached: this needs a security-lead approved change request (break_glass_renewal_cap).',
  revision_conflict: 'The value changed since this proposal was made; propose again from the current revision (revision_conflict).',
};

/** One line for a refused or failed write, with the shared 403 copy and the reason codes in words. */
export function failureCopy(action: string, result: Extract<GovWrite, { ok: false }>, role?: string | null): string {
  if (result.status === 0) return `${action}: the service did not answer. Nothing was changed.`;
  if (result.status === 401) return 'Your session has ended. Sign in again to continue.';
  const reason = result.details.map((d) => REASONS[d]).find(Boolean)
    ?? (result.message.startsWith('break_glass_renewal_cap') ? REASONS.break_glass_renewal_cap : undefined);
  if (result.licence) return `${action} refused: enterprise feature, licence required (feature: ${result.licence.feature}). See the Edition page (/operator/edition).`;
  if (reason) return `${action} refused (${result.status}): ${reason}`;
  if (result.status === 403) return forbiddenCopy(role);
  if (result.status === 404) return `${action}: not found, or this feature is not enabled.`;
  if (result.status === 503) return `${action}: the service is unavailable (503). Nothing was changed.`;
  return `${action} refused (${result.status})${result.message ? `: ${result.message}` : ''}.`;
}

/** "…1a2b3c4d" for a long id; the full value belongs in a title attribute. */
export function shortId(id: string): string {
  return id.length > 12 ? `…${id.slice(-8)}` : id || '—';
}

/** An RFC3339 timestamp as "2026-10-09 12:00 UTC", or a dash. */
export function utc(value: unknown): string {
  const s = text(value);
  if (!s) return '—';
  const at = new Date(s);
  if (Number.isNaN(at.getTime())) return s;
  return at.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

/** A datetime-local value read as UTC, as RFC3339 ("2026-10-09T12:00:00Z"); '' when empty or malformed. */
export function fromUtcInput(value: string): string {
  const v = value.trim();
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(v)) return `${v}:00Z`;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(v)) return `${v}Z`;
  return '';
}

/** A datetime-local default (UTC) offset from now by hours. */
export function utcInputIn(hours: number): string {
  return new Date(Date.now() + hours * 3_600_000).toISOString().slice(0, 16);
}

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type SearchParams = Promise<Record<string, string | string[] | undefined>>;

/** The first value of a query parameter when it matches the pattern, else ''. */
export function param(params: Record<string, string | string[] | undefined>, key: string, pattern: RegExp = /^[A-Za-z0-9._:@/-]{1,256}$/): string {
  const raw = params[key];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return typeof value === 'string' && pattern.test(value) ? value : '';
}

export type AgentOption = { id: string; name: string; origin: string };
export type VersionOption = { id: string; ordinal: number };

/** Server only: the registered agents for a picker (GET /v1/agents), by name. */
export async function readAgents(): Promise<{ read: GovRead; agents: AgentOption[] }> {
  const read = await govRead('/v1/agents');
  const agents = read.status === 'ok'
    ? itemsOf(read.body).map((a) => ({ id: text(a.id), name: text(a.name) || text(a.id), origin: text(a.origin) })).filter((a) => UUID.test(a.id))
    : [];
  agents.sort((a, b) => a.name.localeCompare(b.name));
  return { read, agents };
}

/** Server only: an agent's versions, newest (highest ordinal) first. */
export async function readVersions(agentId: string): Promise<{ read: GovRead; versions: VersionOption[] }> {
  const read = await govRead(`/v1/agents/${encodeURIComponent(agentId)}/versions`, { item: true });
  const versions = read.status === 'ok'
    ? itemsOf(read.body).map((v) => ({ id: text(v.id), ordinal: typeof v.ordinal === 'number' ? v.ordinal : 0 })).filter((v) => UUID.test(v.id))
    : [];
  versions.sort((a, b) => b.ordinal - a.ordinal);
  return { read, versions };
}
