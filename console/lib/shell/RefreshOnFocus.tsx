'use client';

import { type ReactElement, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { Button } from '../../design';

export function RefreshOnFocus({ minIntervalMs = 10_000 }: { minIntervalMs?: number }): ReactElement {
  const router = useRouter();
  useEffect(() => {
    let last = Date.now();
    const onFocus = () => {
      const now = Date.now();
      if (now - last < minIntervalMs) return;
      last = now;
      router.refresh();
    };
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, [router, minIntervalMs]);
  return <Button onClick={() => router.refresh()}>Refresh</Button>;
}
