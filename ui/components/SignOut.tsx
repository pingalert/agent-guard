'use client';
// demo-profile: ends the session with identity's POST /auth/logout (same-origin, forwarded to the
// control API by ui/proxy.ts in session mode). apiFetch adds the ag_csrf double-submit
// X-CSRF-Token the handler requires. 204, or 401 for a session that is already gone, goes to /login.
import { useState } from 'react';
import { apiFetch } from '../lib/api/transport';

export async function signOut(fetcher: typeof apiFetch = apiFetch): Promise<'ok' | 'failed'> {
  try {
    const response = await fetcher('/auth/logout', { method: 'POST' });
    return response.status === 204 || response.status === 401 ? 'ok' : 'failed';
  } catch {
    return 'failed';
  }
}

export function SignOut() {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  async function click() {
    setBusy(true);
    if (await signOut() === 'ok') {
      window.location.assign('/login');
      return;
    }
    setFailed(true);
    setBusy(false);
  }
  return <>
    <button type="button" className="rail-signout" disabled={busy} onClick={click}>Sign out</button>
    {failed && <em role="status" className="rail-signout-failed"> Sign-out failed; try again.</em>}
  </>;
}
