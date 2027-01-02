import type { ReactElement } from 'react';
import { Icon, Toast } from '../../design';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { type Failed, NOT_ACCEPTED_TEXT, type Problems, RETRY_TEXT } from './connectors';

/** A text field that says what is wrong with it. With onValue it is controlled; without, the form reads it on submit. */
export function TextEntry({ label, name, hint, problems, value, onValue }: {
  label: string; name: string; hint: string; problems: Problems; value?: string; onValue?: (value: string) => void;
}): ReactElement {
  const problem = problems[name];
  const [hintId, errorId] = [`field-${name}-hint`, `field-${name}-error`];
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={`field-${name}`}>{label}</label>
      <input className="ag-input" type="text" id={`field-${name}`} name={name} value={value} autoComplete="off" autoCapitalize="none" spellCheck={false}
        aria-invalid={problem ? 'true' : undefined} aria-describedby={problem ? `${hintId} ${errorId}` : hintId}
        onChange={onValue ? event => onValue(event.target.value) : undefined} />
      <span className="ag-field-hint" id={hintId}>{hint}</span>
      {problem ? <p className="ag-field-error" id={errorId} role="alert"><Icon name="alert" /> {problem}</p> : null}
    </div>
  );
}

/** A write that failed, as fixed copy. No answer and a refused value keep the form in place, so they never offer to load the page again. */
export function FailedNotice({ outcome, capability, retryHref }: { outcome: Failed; capability: string; retryHref: string }): ReactElement | null {
  switch (outcome.kind) {
    case 'unauthenticated': return null;
    case 'field': return <Toast tone="error" title={NOT_ACCEPTED_TEXT} />;
    case 'retry': return <Toast tone="error" title={RETRY_TEXT} />;
    default: return <OutcomeState outcome={outcome} capability={capability} retryHref={retryHref} canManageLicence />;
  }
}
