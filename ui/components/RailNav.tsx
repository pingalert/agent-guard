'use client';
// the rail's navigation with the current route marked. The path is read in the browser
// (usePathname); NavRegistry itself stays a plain component.
import { usePathname } from 'next/navigation';
import { NavRegistry } from './NavRegistry';
import { activeHref } from '../lib/nav';
import type { Access } from '../lib/access';

export function RailNav({ packs, access }: { packs: readonly string[]; access: Access | null }) {
  return <NavRegistry packs={packs} access={access} current={activeHref(usePathname())} />;
}
