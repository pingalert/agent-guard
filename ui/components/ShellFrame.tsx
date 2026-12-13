'use client';
// the one app frame around every page: the rail beside the page content. The sign-in
// page keeps its own full-page layout, so it renders bare.
import { usePathname } from 'next/navigation';
import type { ReactNode } from 'react';

export function ShellFrame({ rail, children }: { rail: ReactNode; children: ReactNode }) {
  const path = usePathname();
  if (path === '/login' || path?.startsWith('/login/')) return <>{children}</>;
  return <div className="shell">{rail}<div className="shell-main">{children}</div></div>;
}
