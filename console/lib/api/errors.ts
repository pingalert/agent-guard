export type ApiOutcome<T> =
  | { kind: 'ok'; data: T }
  | { kind: 'field'; fields: Record<string, string>; reason?: string; pointers?: string[] }
  | { kind: 'unauthenticated' }
  | { kind: 'forbidden'; capability?: string; feature?: string; reason?: string }
  | { kind: 'not_found' }
  | { kind: 'conflict'; reason?: string; steps?: string[]; changeRequestId?: string }
  | { kind: 'retry'; requestId?: string; rateLimited?: true; reason?: string };

const REQUEST_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const FIELD_DETAIL = /^field:([a-z][a-z0-9_.]{0,63})$/;
const CAPABILITY_DETAIL = /^capability:([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)$/;

const FEATURE_DETAIL = /^feature:([a-z][a-z0-9_.]{0,63})$/;
const STEP_DETAIL = /^step:([a-z][a-z0-9_]{0,63})$/;
// The open change request a refused write has to wait for.
const CHANGE_REQUEST_DETAIL = /^change_request_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
// A JSON pointer into the request body (property names and indices only), as an invalid policy overlay or test case lists them after its reason.
const POINTER_DETAIL = /^\/[A-Za-z0-9_.~\/-]{0,255}$/;
// A reason is a bare name, or `reason=<name>` as the held-call routes send it.
const REASON = /^(?:reason=)?([a-z][a-z0-9_]{0,63})$/;

/** The reason a route the licence does not cover is refused with; the API sends it as reason_code, not as a detail. */
export const LICENCE_REQUIRED = 'enterprise_licence_required';

function licenceRefusal(body: unknown): boolean {
  return typeof body === 'object' && body !== null && 'reason_code' in body && body.reason_code === LICENCE_REQUIRED;
}

function details(body: unknown): string[] {
  if (!body || typeof body !== 'object' || !('details' in body) || !Array.isArray(body.details)) return [];
  // Preserve positions: only the first detail can be a reason.
  return body.details.map(value => typeof value === 'string' ? value : '');
}

function reasonOf(body: unknown) {
  const match = REASON.exec(details(body)[0] ?? '');
  return match ? { reason: match[1] } : {};
}

function pointersOf(body: unknown) {
  const pointers = details(body).slice(1).filter(detail => POINTER_DETAIL.test(detail));
  return pointers.length > 0 ? { pointers } : {};
}

function stepsOf(body: unknown) {
  const steps: string[] = [];
  for (const detail of details(body)) {
    const match = STEP_DETAIL.exec(detail);
    if (match) steps.push(match[1]);
  }
  return steps.length > 0 ? { steps } : {};
}

function changeRequestOf(body: unknown) {
  const id = details(body).map(detail => CHANGE_REQUEST_DETAIL.exec(detail)?.[1]).find(Boolean);
  return id ? { changeRequestId: id } : {};
}

function fieldErrors(body: unknown) {
  const fields: Record<string, string> = {};
  for (const detail of details(body)) {
    const match = FIELD_DETAIL.exec(detail);
    if (match) fields[match[1]] = 'invalid';
  }
  return fields;
}

function forbidden(body: unknown): ApiOutcome<never> {
  const all = details(body);
  const capability = all.map(detail => CAPABILITY_DETAIL.exec(detail)?.[1]).find(Boolean);
  const feature = all.map(detail => FEATURE_DETAIL.exec(detail)?.[1]).find(Boolean);
  return { kind: 'forbidden', ...(capability ? { capability } : {}), ...(feature ? { feature } : {}), ...(licenceRefusal(body) ? { reason: LICENCE_REQUIRED } : reasonOf(body)) };
}

function requestIdOf(body: unknown) {
  if (body && typeof body === 'object' && 'request_id' in body &&
      typeof body.request_id === 'string' && REQUEST_ID.test(body.request_id)) {
    return { requestId: body.request_id };
  }
  return {};
}

export function errorOutcome(status: number, body: unknown): ApiOutcome<never> {
  if (status === 400) return { kind: 'field', fields: fieldErrors(body), ...reasonOf(body), ...pointersOf(body) };
  if (status === 401) return { kind: 'unauthenticated' };
  if (status === 403) return forbidden(body);
  if (status === 404) return { kind: 'not_found' };
  if (status === 409 || status === 412) return { kind: 'conflict', ...reasonOf(body), ...stepsOf(body), ...changeRequestOf(body) };
  if (status === 429) return { kind: 'retry', rateLimited: true, ...requestIdOf(body) };
  // A 503 keeps the reason it names, so a missing capability of the installation reads apart from an outage.
  if (status === 503) return { kind: 'retry', ...requestIdOf(body), ...reasonOf(body) };
  return { kind: 'retry', ...requestIdOf(body) };
}

export async function readOutcome<T>(response: Response): Promise<ApiOutcome<T>> {
  if (!response.ok) return errorOutcome(response.status, await response.json().catch(() => null));
  try {
    const text = await response.text();
    return { kind: 'ok', data: text === '' ? null : JSON.parse(text) };
  } catch {
    return { kind: 'retry' };
  }
}
