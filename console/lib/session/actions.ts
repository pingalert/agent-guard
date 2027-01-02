'use server';

import { getSession, type SessionTimes } from './session';

function times(current: SessionTimes | null): SessionTimes | null {
  if (!current) return null;
  const { idleExpiresAt, absoluteExpiresAt } = current;
  return { idleExpiresAt, absoluteExpiresAt };
}

export async function staySignedIn(): Promise<SessionTimes | null> {
  const current = await getSession();
  return times(current);
}

export async function pollSession(): Promise<SessionTimes | null> {
  const current = await getSession({ passive: true });
  return times(current);
}
