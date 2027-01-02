'use client';

import { useState } from 'react';
import { usePoll } from './poll';
import { goToSignIn } from './return-path';

export const LIVE_POLL_MS = 10_000;

export function useLiveData<T>(initial: T, refresh: () => Promise<T | null>, opts?: { active?: boolean }): T {
  const [shown, setShown] = useState<{ initial: T; data: T }>({ initial, data: initial });
  if (shown.initial !== initial) setShown({ initial, data: initial });
  const active = opts?.active !== false;
  usePoll(async () => {
    if (!active) return true;
    try {
      const next = await refresh();
      if (next === null) { goToSignIn(); return true; }
      setShown(current => ({ initial: current.initial, data: next }));
      return true;
    } catch { return false; }
  }, { intervalMs: LIVE_POLL_MS });
  return shown.initial === initial ? shown.data : initial;
}
