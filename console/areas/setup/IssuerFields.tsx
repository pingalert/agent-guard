import type { ReactElement } from 'react';
import { Icon, Toast } from '../../design';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  APPROVALS_OFF_TEXT, type ChangeResult, FOUND_TEXT, type Failed, MAKER_REFUSED_TEXT, MANAGE_CAPABILITY, NOT_ACCEPTED_TEXT, type Problems, RATE_TEXT, RETRY_TEXT, SAME_TEXT, SENT_TEXT,
  requestHref,
} from './issuers';

function Problem({ name, text }: { name: string; text: string | undefined }): ReactElement | null {
  return text === undefined ? null : <p className="ag-field-error" id={`field-${name}-error`} role="alert"><Icon name="alert" /> {text}</p>;
}

const describedBy = (name: string, hint: string | undefined, problem: string | undefined): string | undefined =>
  [hint ? `field-${name}-hint` : '', problem ? `field-${name}-error` : ''].filter(Boolean).join(' ') || undefined;

/** A text field that says what is wrong with it. With onValue it is controlled; without, the form reads it on submit. */
export function TextEntry({ label, name, hint, problems, value, onValue }: {
  label: string; name: string; hint?: string; problems: Problems; value?: string; onValue?: (value: string) => void;
}): ReactElement {
  const problem = problems[name];
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={`field-${name}`}>{label}</label>
      <input className="ag-input" type="text" id={`field-${name}`} name={name} value={value} autoComplete="off" autoCapitalize="none" spellCheck={false}
        aria-invalid={problem ? 'true' : undefined} aria-describedby={describedBy(name, hint, problem)} onChange={onValue ? event => onValue(event.target.value) : undefined} />
      {hint ? <span className="ag-field-hint" id={`field-${name}-hint`}>{hint}</span> : null}
      <Problem name={name} text={problem} />
    </div>
  );
}

export function ChoiceEntry({ label, name, problems, options, value, onValue }: {
  label: string; name: string; problems: Problems; options: readonly { value: string; label: string }[]; value: string; onValue: (value: string) => void;
}): ReactElement {
  const problem = problems[name];
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={`field-${name}`}>{label}</label>
      <select className="ag-input" id={`field-${name}`} name={name} value={value} aria-invalid={problem ? 'true' : undefined}
        aria-describedby={describedBy(name, undefined, problem)} onChange={event => onValue(event.target.value)}>
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
      <Problem name={name} text={problem} />
    </div>
  );
}

/** A write that failed, as fixed copy. No answer and a refused value keep the form in place, so they never offer to load the page again. */
export function FailedNotice({ outcome, retryHref }: { outcome: Failed; retryHref: string }): ReactElement | null {
  switch (outcome.kind) {
    case 'unauthenticated': return null;
    case 'field': return <Toast tone="error" title={NOT_ACCEPTED_TEXT} />;
    case 'retry': return <Toast tone="error" title={outcome.rateLimited ? RATE_TEXT : RETRY_TEXT} />;
    default: return <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={retryHref} canManageLicence />;
  }
}

/** What became of a filed request. `staleText` says what a refused one means on this form. */
export function ChangeNotice({ result, staleText, retryHref }: { result: ChangeResult; staleText: string; retryHref: string }): ReactElement {
  switch (result.kind) {
    case 'sent': return <Toast tone="success" title={SENT_TEXT}><a href={requestHref(result.id)}>View the change request</a></Toast>;
    case 'found': return <Toast tone="info" title={FOUND_TEXT}><a href={requestHref(result.id)}>View the change request</a></Toast>;
    case 'same': return <Toast tone="info" title={SAME_TEXT} />;
    case 'stale': return <Toast tone="error" title={staleText} />;
    case 'maker_refused': return <Toast tone="error" title={MAKER_REFUSED_TEXT} />;
    case 'off': return <Toast tone="error" title={APPROVALS_OFF_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={retryHref} />;
  }
}
