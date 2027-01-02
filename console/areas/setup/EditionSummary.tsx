import type { ReactElement } from 'react';
import { CopyableId, type DetailField, DetailPanel, Icon, statusMeta } from '../../design';
import type { EditionView } from '../../lib/api/calls';
import { editionName, featureLabel, invalidReasonText, licenceDate, licenceState } from './edition';

export function EditionSummary({ edition }: { edition: EditionView }): ReactElement {
  const state = licenceState(edition);
  const meta = statusMeta(state.status);
  const fields: DetailField[] = [
    { label: 'Edition', value: editionName(edition.edition) },
    { label: 'Status', value: (
      <span className={`ag-badge ${meta.token}`}><Icon name={meta.icon} /><span className="ag-badge-label">{state.label}</span></span>
    ) },
  ];
  if (edition.status === 'invalid') fields.push({ label: 'Problem', value: invalidReasonText(edition.reason) });
  if (edition.licensee) fields.push({ label: 'Licensee', value: edition.licensee });
  if (edition.licence_id) fields.push({ label: 'Licence ID', value: <CopyableId value={edition.licence_id} label="licence ID" /> });
  if (edition.trust) fields.push({ label: 'Signed with', value: edition.trust === 'production' ? 'Production key' : 'Development key' });
  if (edition.not_before && edition.expires_at) fields.push({ label: 'Valid', value: `${licenceDate(edition.not_before)} to ${licenceDate(edition.expires_at)}` });
  if (edition.grace_until) fields.push({ label: 'Grace period ends', value: licenceDate(edition.grace_until) });

  const features = (Array.isArray(edition.features) ? edition.features : []).filter(feature => typeof feature?.id === 'string');
  const featureFields = features.map(feature => (
    { label: featureLabel(feature.id), value: feature.enabled === true ? 'On' : 'Off' }
  ));

  return (
    <>
      <DetailPanel title="Licence" fields={fields} />
      <DetailPanel title="Features" fields={featureFields} />
      <section className="ag-detail" aria-label="Install a licence">
        <h2 className="ag-detail-title">Install or renew a licence</h2>
        <p>A licence is install configuration, set with Helm. The console does not take licence files.</p>
        <ol>
          <li>Store the licence file in a Kubernetes Secret under the key <code className="ag-code">licence.json</code>. Use a new Secret name for each licence.</li>
          <li>Set <code className="ag-code">licence.secretName</code> to that Secret&apos;s name in your Helm values.</li>
          <li>Run <code className="ag-code">helm upgrade</code>. The control API reads the licence when it starts.</li>
        </ol>
      </section>
    </>
  );
}
