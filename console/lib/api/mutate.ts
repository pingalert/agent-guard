import { type Call, type HttpMethod, callPath } from './calls';
import { type ApiOutcome, readOutcome } from './errors';

const CSRF_COOKIE = 'ag_csrf';
const MAX_ATTEMPTS = 2;

export function keyKeeper(): (body: unknown) => string {
  let kept: { text: string | undefined; key: string } | null = null;
  return body => {
    const text = JSON.stringify(body);
    if (kept === null || kept.text !== text) kept = { text, key: crypto.randomUUID() };
    return kept.key;
  };
}

function send(path: string, method: HttpMethod, body: unknown, key: string, ifMatch?: string, rawBody?: string, ifNoneMatch?: '*'): Promise<Response> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Idempotency-Key': key,
  };
  const prefix = CSRF_COOKIE + '=';
  const csrf = document.cookie.split(/;\s*/).find(part => part.startsWith(prefix));
  if (csrf) headers['X-CSRF-Token'] = csrf.slice(prefix.length);
  if (ifMatch !== undefined) headers['If-Match'] = ifMatch;
  if (ifNoneMatch !== undefined) headers['If-None-Match'] = ifNoneMatch;
  const init: RequestInit = { method, headers, cache: 'no-store', credentials: 'same-origin', redirect: 'manual' };
  if (rawBody !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = rawBody;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  // Only fetch failures, including synchronous throws, enter the retry loop.
  return Promise.resolve().then(() => fetch(path, init));
}

export async function mutate<P, T>(call: Call<P, T>, params: P, body: unknown,
  opts?: { retry?: boolean; idempotencyKey?: string; ifMatch?: string; ifNoneMatch?: '*'; rawBody?: string; query?: Record<string, string> }): Promise<ApiOutcome<T>> {
  if (call.spec.method === 'GET') throw new Error('mutate refuses GET');
  if (opts?.rawBody !== undefined && body !== undefined) throw new Error('mutate refuses rawBody with a body');
  const path = callPath(call, params);
  if (path === null) return { kind: 'not_found' };
  const target = opts?.query ? `${path}?${new URLSearchParams(opts.query)}` : path;
  const attempts = opts?.retry === false ? 1 : MAX_ATTEMPTS;
  for (let n = 1; n <= attempts; n += 1) {
    const response = await send(target, call.spec.method, body, opts?.idempotencyKey ?? crypto.randomUUID(), opts?.ifMatch, opts?.rawBody, opts?.ifNoneMatch).catch(() => null);
    if (response === null) continue;
    if (response.type === 'opaqueredirect') return { kind: 'retry' };
    return readOutcome<T>(response);
  }
  return { kind: 'retry' };
}
