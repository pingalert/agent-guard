/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// how a governance page renders a read that did not succeed. The page's primary
// collection read decides the route (guardPrimary: 401 to /login, a 404 is the pack being off and
// renders the ordinary 404, as the other AGP pages do); every other read failure is an inline
// state in the panel that needed it, so one missing piece never blanks the page.
import { notFound, redirect } from 'next/navigation';
import type { GovRead } from '../../lib/api/gov';
import { forbiddenCopy } from '../../lib/access';
import { Alert, ErrorState } from '../ui/States';
import { LicenceRequired } from '../ui/LicenceRequired';

export function guardPrimary(result: GovRead): void {
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
}

/** The inline state for a failed read, or null when it succeeded. */
export function ReadProblem({ result, what, retryHref, role }: { result: GovRead; what: string; retryHref: string; role?: string | null }) {
  switch (result.status) {
    case 'ok': return null;
    case 'forbidden': return <Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(role)} ({what} needs a role this account does not hold.)</Alert>;
    case 'licence_required': return <LicenceRequired feature={result.feature} />;
    case 'not_entitled': return <Alert tone="neutral" data-testid="read-not-enabled">{what}: not enabled in this installation.</Alert>;
    case 'not_found': return <Alert tone="neutral" data-testid="read-not-found">{what}: nothing found for that id.</Alert>;
    case 'invalid': return <Alert tone="warning" data-testid="read-invalid">{what}: the request was refused{result.message ? ` (${result.message})` : ''}.</Alert>;
    case 'unauthorized': return <Alert tone="warning">Your session has ended. <a href="/login">Sign in</a> again.</Alert>;
    default: return <ErrorState title="Connection interrupted" retryHref={retryHref} retryLabel="Retry connection"><p>{what} could not be read right now.</p></ErrorState>;
  }
}
