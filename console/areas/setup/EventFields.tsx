import type { ReactElement } from 'react';
import { Icon, Toast } from '../../design';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { EVENTS_PATH, EXPORTS_PATH, type Failed, MANAGE_CAPABILITY, NOT_ACCEPTED_TEXT, type Problems, RETRY_TEXT } from './events';

/** A field that says what is wrong with it. The form reads its value on submit. */
export function TextEntry({ label, name, hint, problems, kind = 'text', defaultValue }: {
  label: string; name: string; hint?: string; problems: Problems; kind?: 'text' | 'lines' | 'time'; defaultValue?: string;
}): ReactElement {
  const problem = problems[name];
  const field = {
    id: `field-${name}`, name, defaultValue, autoComplete: 'off', autoCapitalize: 'none', spellCheck: false, 'aria-invalid': problem ? ('true' as const) : undefined,
    'aria-describedby': [hint ? `field-${name}-hint` : '', problem ? `field-${name}-error` : ''].filter(Boolean).join(' ') || undefined,
  };
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={field.id}>{label}</label>
      {kind === 'lines' ? <textarea className="ag-input ag-textarea" {...field} />
        : kind === 'time' ? <input className="ag-input" type="datetime-local" step="1" {...field} />
          : <input className="ag-input" type="text" {...field} />}
      {hint ? <span className="ag-field-hint" id={`field-${name}-hint`}>{hint}</span> : null}
      {problem ? <p className="ag-field-error" id={`field-${name}-error`} role="alert"><Icon name="alert" /> {problem}</p> : null}
    </div>
  );
}

/** A write that failed, as fixed copy. No answer and a refused value keep the form in place, so they never offer to load the page again. */
export function FailedNotice({ outcome, retryHref }: { outcome: Failed; retryHref: string }): ReactElement | null {
  switch (outcome.kind) {
    case 'unauthenticated': return null;
    case 'field': return <Toast tone="error" title={NOT_ACCEPTED_TEXT} />;
    case 'retry': return <Toast tone="error" title={RETRY_TEXT} />;
    default: return <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={retryHref} canManageLicence />;
  }
}

export function EventTabs({ current }: { current: 'subscriptions' | 'exports' }): ReactElement {
  return (
    <nav aria-label="Event subscriptions and exports">
      <ul className="ag-tabs">
        <li><a className="ag-rail-link" href={EVENTS_PATH} aria-current={current === 'subscriptions' ? 'page' : undefined}>Subscriptions</a></li>
        <li><a className="ag-rail-link" href={EXPORTS_PATH} aria-current={current === 'exports' ? 'page' : undefined}>Exports</a></li>
      </ul>
    </nav>
  );
}
