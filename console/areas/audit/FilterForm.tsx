import type { ReactElement } from 'react';
import { Button, SelectField, TextField } from '../../design';
import type { Window } from './query';

export type FilterField =
  | { kind: 'text'; name: string; label: string; hint?: string }
  | { kind: 'select'; name: string; label: string; options: readonly { value: string; label: string }[] };

export const ANY_OPTION = { value: '', label: 'Any' } as const;

function hrefOf(basePath: string, query: Readonly<Record<string, string>>): string {
  const search = new URLSearchParams(Object.entries(query).filter(([, value]) => value !== '')).toString();
  return search === '' ? basePath : `${basePath}?${search}`;
}

/** The filters of an Audit list as a plain GET form: the window in UTC, presets that keep the other filters, and one field each.
 * `hidden` values (such as a view) go with every submit, preset and Clear. */
export function FilterForm({ basePath, window, presets, fields, values, hidden = {} }: {
  basePath: string; window: Window; presets: readonly { label: string; window: Window }[];
  fields: readonly FilterField[]; values: Readonly<Record<string, string>>; hidden?: Readonly<Record<string, string>>;
}): ReactElement {
  return (
    <form className="ag-form" method="get" action={basePath} aria-label="Filters">
      {Object.entries(hidden).map(([name, value]) => <input key={name} type="hidden" name={name} value={value} />)}
      <ul className="ag-tabs" aria-label="Time window">
        {presets.map(preset => <li key={preset.label}><a href={hrefOf(basePath, { ...hidden, ...values, from: preset.window.from, to: preset.window.to })}>{preset.label}</a></li>)}
      </ul>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="field-from">From (UTC)</label>
        <input className="ag-input" id="field-from" name="from" type="datetime-local" step="1" defaultValue={window.from.slice(0, 19)} />
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="field-to">To (UTC)</label>
        <input className="ag-input" id="field-to" name="to" type="datetime-local" step="1" defaultValue={window.to.slice(0, 19)} />
      </div>
      {fields.map(field => field.kind === 'text'
        ? <TextField key={field.name} label={field.label} name={field.name} hint={field.hint} defaultValue={values[field.name] ?? ''} />
        : <SelectField key={field.name} label={field.label} name={field.name} options={[ANY_OPTION, ...field.options]} defaultValue={values[field.name] ?? ''} />)}
      <div className="ag-form-actions">
        <Button variant="primary" type="submit">Apply</Button>
        <a className="ag-button" href={hrefOf(basePath, hidden)}>Clear</a>
      </div>
    </form>
  );
}
