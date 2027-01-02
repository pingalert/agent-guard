import { Icon } from '../icons';
import { type Status, statusMeta } from '../status';

/** A status as colour, icon and label together. */
export function StatusBadge({ status, label }: { status: Status; label?: string }) {
  const meta = statusMeta(status);
  return (
    <span className={`ag-badge ${meta.token}`}>
      <Icon name={meta.icon} />
      <span className="ag-badge-label">{label ?? meta.label}</span>
    </span>
  );
}
