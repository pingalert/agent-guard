import { Icon } from '../icons';

/** A 403: names the missing capability when the API gave one. */
export function PermissionDenied({ capability }: { capability?: string }) {
  return (
    <div className="ag-state ag-state-denied">
      <p className="ag-state-title"><Icon name="lock" /> You do not have permission</p>
      {capability
        ? <p className="ag-state-body">This needs the capability <code className="ag-code">{capability}</code>. Ask an administrator to grant it.</p>
        : <p className="ag-state-body">Ask an administrator for access.</p>}
    </div>
  );
}
