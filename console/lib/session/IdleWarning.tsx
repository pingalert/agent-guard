'use client';

import { useEffect, useRef, useState } from 'react';
import { Button } from '../../design/components/Button';
import { Toast } from '../../design/components/Toast';
import { pollSession, staySignedIn } from './actions';
import { usePoll } from './poll';
import { goToSignIn } from './return-path';
import type { SessionTimes } from './session';

export const WARN_BEFORE_MS = 120_000;
export type IdlePhase = 'quiet' | 'idle' | 'ending' | 'expired';

export function idlePhase(now: number, idleExpiresAt: string, absoluteExpiresAt: string): IdlePhase {
  const idle = Date.parse(idleExpiresAt);
  const absolute = Date.parse(absoluteExpiresAt);
  if (Number.isFinite(idle) && Number.isFinite(absolute)) {
    if (now >= Math.min(idle, absolute)) return 'expired';
    if (absolute - now <= WARN_BEFORE_MS) return 'ending';
    if (idle - now <= WARN_BEFORE_MS) return 'idle';
  }
  return 'quiet';
}

export async function confirmExpired(poll: () => Promise<SessionTimes | null>): Promise<'sign-in' | 'refresh' | 'wait'> {
  try {
    if (await poll() === null) return 'sign-in';
    return 'refresh';
  } catch {
    return 'wait';
  }
}

const IDLE_SIGN_OUT = 'You will be signed out soon because you have been inactive.';
const SESSION_ENDING = 'Your session ends soon. Sign in again to keep working.';

export function IdleNotice({ phase, onStay }: { phase: IdlePhase; onStay?: () => void }) {
  if (phase === 'quiet' || phase === 'expired') return null;
  return (
    <div className="ag-idle-notice">
      <Toast tone="info" title={phase === 'ending' ? SESSION_ENDING : IDLE_SIGN_OUT}>
        {phase === 'ending' ? null : <Button onClick={onStay}>Stay signed in</Button>}
      </Toast>
    </div>
  );
}

export function IdleWarning({ idleExpiresAt, absoluteExpiresAt }: SessionTimes) {
  const [times, setTimes] = useState({ idleExpiresAt, absoluteExpiresAt });
  const [phase, setPhase] = useState<IdlePhase>('quiet');
  const confirmed = useRef(false);

  useEffect(() => {
    setTimes(previous => previous.idleExpiresAt === idleExpiresAt && previous.absoluteExpiresAt === absoluteExpiresAt
      ? previous : { idleExpiresAt, absoluteExpiresAt });
  }, [idleExpiresAt, absoluteExpiresAt]);

  useEffect(() => {
    let timer: ReturnType<typeof setInterval> | undefined;
    let active = true;

    async function checkExpiry() {
      if (!active) return;
      let current: SessionTimes | null = null;
      const decision = await confirmExpired(async () => {
        current = await pollSession();
        return current;
      });
      if (!active) return;
      confirmed.current = true;
      if (decision === 'sign-in') goToSignIn();
      if (decision === 'refresh' && current) setTimes(current);
    }

    function tick() {
      const next = idlePhase(Date.now(), times.idleExpiresAt, times.absoluteExpiresAt);
      setPhase(next);
      if (next === 'expired') {
        clearInterval(timer);
        // A fast clock can still see the server's refreshed times as expired.
        if (!confirmed.current) queueMicrotask(checkExpiry);
      } else {
        confirmed.current = false;
      }
    }
    timer = setInterval(tick, 1000);
    tick();
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [times]);

  function update(current: SessionTimes | null) {
    if (current === null) goToSignIn();
    else setTimes(current);
  }

  async function refresh() {
    update(await pollSession());
    return true;
  }
  usePoll(refresh, { intervalMs: 60_000 });

  function onStay() {
    // On failure keep the warning and let the user retry.
    void staySignedIn().then(update, () => {});
  }
  return <IdleNotice phase={phase} onStay={onStay} />;
}
