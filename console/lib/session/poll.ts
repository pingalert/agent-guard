'use client';

import { useEffect, useRef } from 'react';

export const DEFAULT_INTERVAL_MS = 10_000;
const MAX_DELAY_MS = 60_000;

export function nextDelay(base: number, failures: number): number {
  return Math.min(base * 2 ** failures, Math.max(base, MAX_DELAY_MS));
}

export function startPoll(fn: () => Promise<boolean>, opts?: { intervalMs?: number }): () => void {
  const base = opts?.intervalMs ?? DEFAULT_INTERVAL_MS;
  const hidden = () => document.visibilityState === 'hidden';
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  let inFlight = false;
  let failures = 0;

  function schedule() {
    if (!stopped && !hidden()) timer = setTimeout(run, nextDelay(base, failures));
  }

  async function run() {
    if (stopped || inFlight || hidden()) return;
    inFlight = true;
    let ok: boolean;
    try {
      ok = await fn();
    } catch {
      ok = false;
    }
    inFlight = false;
    failures = ok ? 0 : failures + 1;
    schedule();
  }

  function visibilityChanged() {
    clearTimeout(timer); if (!hidden()) void run();
  }

  document.addEventListener('visibilitychange', visibilityChanged);
  schedule();
  return () => {
    stopped = true;
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', visibilityChanged);
  };
}

export function usePoll(fn: () => Promise<boolean>, opts?: { intervalMs?: number }): void {
  const intervalMs = opts?.intervalMs;
  const latest = useRef(fn);
  useEffect(() => { latest.current = fn; }, [fn]);
  useEffect(() => startPoll(() => latest.current(), { intervalMs }), [intervalMs]);
}
