import { redirect } from 'next/navigation';
import type { ReactNode } from 'react';
import { ErrorState } from '../../design';
import { navFor, railFor } from '../../lib/nav';
import { IdleWarning } from '../../lib/session/IdleWarning';
import { getSession } from '../../lib/session/session';
import { enabledPacks, readEdition, signedOutTarget } from '../../lib/shell/reads';
import { ShellFrame } from '../../lib/shell/ShellFrame';
import { SignInRedirect } from '../../lib/shell/SignInRedirect';
import { ThemeToggle } from '../../lib/shell/ThemeToggle';
import { UserMenu } from '../../lib/shell/UserMenu';
import '../shell.css';

export default async function ConsoleLayout({ children }: { children: ReactNode }) {
  let session;
  try {
    session = await getSession();
  } catch {
    return <main className="ag-main" id="ag-main"><ErrorState variant="retry" action={{ label: 'Try again', href: '/' }} /></main>;
  }
  if (!session) {
    if ((await signedOutTarget()) === 'setup-incomplete') redirect('/setup-incomplete');
    return <SignInRedirect />;
  }
  const [packs, edition] = await Promise.all([enabledPacks(), readEdition()]);
  const topBar = <>
    {session.tenantName && <span>{session.tenantName}</span>}
    {edition.label && <span className="ag-badge ag-status-pending">{edition.label}</span>}
    <ThemeToggle />
    <UserMenu displayName={session.displayName || 'Your account'} />
  </>;
  return <ShellFrame rail={railFor(navFor(session, packs, edition.features))} topBar={topBar}>
    <IdleWarning idleExpiresAt={session.idleExpiresAt} absoluteExpiresAt={session.absoluteExpiresAt} />
    {children}
  </ShellFrame>;
}
