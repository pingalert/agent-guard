'use client';

import { useState } from 'react';
import { Toast } from '../../design';
import { logout } from '../api/calls';
import { mutate } from '../api/mutate';

export async function signOut(): Promise<'signed-out' | 'failed'> {
  const outcome = await mutate(logout, {}, undefined);
  if (outcome.kind !== 'ok' && outcome.kind !== 'unauthenticated') return 'failed';
  window.location.assign('/');
  return 'signed-out';
}

export function UserMenu({ displayName }: { displayName: string }) {
  const [failed, setFailed] = useState(false);
  return <details className="ag-user-menu">
    <summary className="ag-button">{displayName}</summary>
    <ul className="ag-user-menu-list">
      <li><a href="/account">My account</a></li>
      <li><button type="button" className="ag-button" onClick={async () => setFailed(await signOut() === 'failed')}>Sign out</button></li>
    </ul>
    {failed && <Toast tone="error" title="Sign out failed. Try again." />}
  </details>;
}
