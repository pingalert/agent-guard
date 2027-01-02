import type { ReactElement } from 'react';
import { Icon, Toast } from '../../design';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { type Failed, MCP_SERVERS_PATH, NOT_ACCEPTED_TEXT, type Problems, RATE_TEXT, RETRY_TEXT, TOOLS_PATH } from './tools';

function Problem({ name, text }: { name: string; text: string | undefined }): ReactElement | null {
  return text === undefined ? null : <p className="ag-field-error" id={`field-${name}-error`}><Icon name="alert" /> {text}</p>;
}

const describedBy = (name: string, hint: string | undefined, problem: string | undefined): string | undefined =>
  [hint ? `field-${name}-hint` : '', problem ? `field-${name}-error` : ''].filter(Boolean).join(' ') || undefined;

/** A text field that says what is wrong with it. With onValue it is controlled; without, the form reads it on submit. */
export function TextEntry({ label, name, hint, problems, multiline, code, value, onValue }: {
  label: string; name: string; hint?: string; problems: Problems; multiline?: boolean; code?: boolean; value?: string; onValue?: (value: string) => void;
}): ReactElement {
  const problem = problems[name];
  const control = {
    id: `field-${name}`, name, value, autoComplete: 'off', autoCapitalize: 'none', spellCheck: false,
    'aria-invalid': problem ? ('true' as const) : undefined, 'aria-describedby': describedBy(name, hint, problem),
    onChange: onValue ? (event: { target: { value: string } }) => onValue(event.target.value) : undefined,
  };
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={control.id}>{label}</label>
      {multiline ? <textarea className={code ? 'ag-input ag-textarea ag-code-input' : 'ag-input ag-textarea'} {...control} /> : <input className="ag-input" type="text" {...control} />}
      {hint ? <span className="ag-field-hint" id={`field-${name}-hint`}>{hint}</span> : null}
      <Problem name={name} text={problem} />
    </div>
  );
}

export function ChoiceEntry({ label, name, hint, problems, options, value, onValue }: {
  label: string; name: string; hint?: string; problems: Problems; options: readonly { value: string; label: string }[]; value: string; onValue: (value: string) => void;
}): ReactElement {
  const problem = problems[name];
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={`field-${name}`}>{label}</label>
      <select className="ag-input" id={`field-${name}`} name={name} value={value} aria-invalid={problem ? 'true' : undefined}
        aria-describedby={describedBy(name, hint, problem)} onChange={event => onValue(event.target.value)}>
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
      {hint ? <span className="ag-field-hint" id={`field-${name}-hint`}>{hint}</span> : null}
      <Problem name={name} text={problem} />
    </div>
  );
}

/** Tick boxes under one label. */
export function TickEntry({ label, name, problems, options, chosen, onToggle }: {
  label: string; name: string; problems: Problems; options: readonly { value: string; label: string }[]; chosen: readonly string[]; onToggle: (value: string) => void;
}): ReactElement {
  return (
    <div className="ag-field" role="group" aria-label={label} aria-describedby={problems[name] ? `field-${name}-error` : undefined}>
      <span className="ag-field-label">{label}</span>
      {options.map(option => <label key={option.value}>
        <input type="checkbox" name={name} value={option.value} checked={chosen.includes(option.value)} onChange={() => onToggle(option.value)} /> {option.label}
      </label>)}
      <Problem name={name} text={problems[name]} />
    </div>
  );
}

/** A write that failed, as fixed copy. No answer and a refused value keep the form in place, so they never offer to load the page again. */
export function FailedNotice({ outcome, capability, retryHref, retryText = RETRY_TEXT }: {
  outcome: Failed; capability: string; retryHref: string; retryText?: string;
}): ReactElement | null {
  switch (outcome.kind) {
    case 'unauthenticated': return null;
    case 'field': return <Toast tone="error" title={NOT_ACCEPTED_TEXT} />;
    case 'retry': return <Toast tone="error" title={outcome.rateLimited ? RATE_TEXT : retryText} />;
    default: return <OutcomeState outcome={outcome} capability={capability} retryHref={retryHref} />;
  }
}

export function ToolTabs({ current }: { current: 'tools' | 'servers' }): ReactElement {
  return (
    <nav aria-label="Tools and MCP servers">
      <ul className="ag-tabs">
        <li><a className="ag-rail-link" href={TOOLS_PATH} aria-current={current === 'tools' ? 'page' : undefined}>Tools</a></li>
        <li><a className="ag-rail-link" href={MCP_SERVERS_PATH} aria-current={current === 'servers' ? 'page' : undefined}>MCP servers</a></li>
      </ul>
    </nav>
  );
}
