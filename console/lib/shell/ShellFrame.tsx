'use client';

import { usePathname } from 'next/navigation';
import type { ReactNode } from 'react';
import { AppShell, type RailItem } from '../../design';
import { longestMatch } from './active';

export function activeHref(rail: readonly RailItem[], pathname: string): string {
  return longestMatch(rail.flatMap(area => [area.href, ...(area.children ?? []).map(child => child.href)]), pathname) ?? '';
}

export function ShellFrame({ rail, topBar, children }: { rail: RailItem[]; topBar: ReactNode; children: ReactNode }) {
  return <AppShell productName="Agent Guard" rail={rail} currentHref={activeHref(rail, usePathname())} topBar={topBar}>
    {children}
  </AppShell>;
}
