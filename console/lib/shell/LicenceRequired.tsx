import type { ReactElement } from 'react';
import { featureLabel } from '../../areas/setup/edition';
import { Icon } from '../../design';

export const LICENCE_TITLE = 'Not included in your licence';
export const EDITION_PATH = '/setup/edition';

/** A route the licence does not cover: names the feature, and links someone who manages the licence to it. */
export function LicenceRequired({ feature, canManage }: { feature: string; canManage: boolean }): ReactElement {
  return (
    <div className="ag-state ag-state-denied">
      <p className="ag-state-title"><Icon name="lock" /> {LICENCE_TITLE}</p>
      <p className="ag-state-body">This needs <strong>{featureLabel(feature)}</strong>, which your licence does not include.</p>
      {canManage
        ? <a className="ag-button" href={EDITION_PATH}>Edition and licence</a>
        : <p className="ag-state-body">Ask an administrator about the licence.</p>}
    </div>
  );
}
