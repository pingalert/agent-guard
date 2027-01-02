import { Icon } from '../icons';
import { CopyableId } from './CopyableId';
import type { StateAction } from './EmptyState';

/** The error outcomes a page shows in place of its content; the first three are ApiOutcome kinds by name. */
export type ErrorVariant = 'retry' | 'conflict' | 'not_found' | 'bad_address';

const TEXT: Record<ErrorVariant, { title: string; body: string }> = {
  retry: { title: 'Something went wrong', body: 'Try again in a moment. If it keeps happening, give your administrator the request ID.' },
  conflict: { title: 'This changed since you loaded it', body: 'Reload to see the latest version, then try again.' },
  not_found: { title: 'Not found', body: 'It may have been removed, or the link may be wrong.' },
  bad_address: { title: 'This list address is not valid', body: 'A filter or page position in the address was not recognised.' },
};

/** Fixed text per variant; the request ID is shown for retry only. */
export function ErrorState({ variant, requestId, action }: { variant: ErrorVariant; requestId?: string; action?: StateAction }) {
  const text = TEXT[variant];
  return (
    <div className="ag-state ag-state-error" role="alert">
      <p className="ag-state-title"><Icon name="alert" /> {text.title}</p>
      <p className="ag-state-body">{text.body}</p>
      {variant === 'retry' && requestId ? <p className="ag-state-id">Request ID <CopyableId value={requestId} label="request ID" /></p> : null}
      {action ? <a className="ag-button" href={action.href}>{action.label}</a> : null}
    </div>
  );
}
