import { utcText } from '../../../../areas/audit/compliance';
import { ALGORITHM_TEXT, isKeyView, KEYS_CAPABILITY, KEYS_INTRO, KEYS_PATH, KEYS_TITLE, type KeyRow, keyRows, NO_END_TEXT, SIGNING_UNAVAILABLE, SIGNING_UNAVAILABLE_TEXT, SIGNING_UNAVAILABLE_TITLE } from '../../../../areas/audit/keys';
import { fixedText } from '../../../../areas/audit/labels';
import { type Column, CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge } from '../../../../design';
import { verdictPublicKey } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

const COLUMNS: readonly Column<KeyRow>[] = [
  { key: 'key', header: 'Key ID', cell: row => <CopyableId value={row.keyId} label="key ID" />, wrap: true },
  { key: 'current', header: 'Current', cell: row => row.current ? 'Yes' : 'No' },
  { key: 'status', header: 'Status', cell: row => <StatusBadge status={row.status.status} label={row.status.label} /> },
  { key: 'until', header: 'Valid until', cell: row => row.notAfter === null ? NO_END_TEXT : utcText(row.notAfter) },
  { key: 'scope', header: 'Scope', cell: row => row.scope },
  { key: 'public', header: 'Public key', cell: row => <CopyableId value={row.publicKey} label="public key" />, wrap: true },
];

export default async function KeysPage() {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'keys');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const outcome = await request(verdictPublicKey, {});
  if (outcome.kind === 'retry' && outcome.reason === SIGNING_UNAVAILABLE) {
    return <><h1>{KEYS_TITLE}</h1><EmptyState title={SIGNING_UNAVAILABLE_TITLE}>{SIGNING_UNAVAILABLE_TEXT}</EmptyState></>;
  }
  if (outcome.kind !== 'ok') return <><h1>{KEYS_TITLE}</h1><OutcomeState outcome={outcome} capability={KEYS_CAPABILITY} retryHref={KEYS_PATH} /></>;
  if (!isKeyView(outcome.data)) return <><h1>{KEYS_TITLE}</h1><ErrorState variant="retry" action={{ label: 'Try again', href: KEYS_PATH }} /></>;
  const view = outcome.data;
  const algorithm = fixedText(ALGORITHM_TEXT, view.algorithm);
  return <>
    <h1>{KEYS_TITLE}</h1>
    <p>{KEYS_INTRO}</p>
    <a className="ag-button" href={KEYS_PATH}>Refresh</a>
    <DetailPanel title="Current key" fields={[
      { label: 'Algorithm', value: algorithm ?? <code className="ag-code">{view.algorithm}</code> },
      { label: 'Key ID', value: <CopyableId value={view.key_id} label="key ID" /> },
      { label: 'Public key', value: <CopyableId value={view.public_key} label="public key" /> },
    ]} />
    <DataTable caption="Keyring" basePath={KEYS_PATH} columns={COLUMNS} rows={keyRows(view)} rowKey={row => row.keyId}
      page={{ filters: {}, invalid: false }} empty={<EmptyState title="No keys in the keyring" />} />
  </>;
}
