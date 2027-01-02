import { EditionSummary } from '../../../../areas/setup/EditionSummary';
import { ErrorState, PermissionDenied } from '../../../../design';
import { edition } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';

export default async function EditionPage() {
  const session = await getSession();
  if (!session) return null;
  if (!can(session, 'entitlement.manage')) return <PermissionDenied capability="entitlement.manage" />;

  const outcome = await request(edition, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="entitlement.manage" retryHref="/setup/edition" />;
  if (!outcome.data || typeof outcome.data.status !== 'string') return <ErrorState variant="retry" action={{ label: 'Try again', href: '/setup/edition' }} />;

  return (
    <>
      <h1>Edition and licence</h1>
      <EditionSummary edition={outcome.data} />
    </>
  );
}
