import { cookies } from 'next/headers';
import { controlApiOrigin } from '../runtime';
import { type Call, callPath } from './calls';
import { type ApiOutcome, readOutcome } from './errors';

const SESSION_COOKIE = 'ag_session';

export async function request<P, T>(call: Call<P, T>, params: P,
  opts?: { passive?: boolean; query?: Record<string, string> }): Promise<ApiOutcome<T>> {
  if (call.spec.method !== 'GET') throw new Error('request requires GET');
  const path = callPath(call, params);
  if (path === null) return { kind: 'not_found' };
  const origin = controlApiOrigin();
  if (!origin) return { kind: 'retry' };

  const jar = await cookies();
  const session = jar.get(SESSION_COOKIE);
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (session) headers.Cookie = `${SESSION_COOKIE}=${session.value}`;
  if (opts?.passive === true) headers['X-AG-Passive'] = '1';
  const query = opts?.query ? '?' + new URLSearchParams(opts.query) : '';
  try {
    const response = await fetch(origin + path + query, {
      method: 'GET', headers, cache: 'no-store', redirect: 'manual',
    });
    return readOutcome<T>(response);
  } catch {
    return { kind: 'retry' };
  }
}
