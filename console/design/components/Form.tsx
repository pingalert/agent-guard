import type { FormEventHandler, ReactElement, ReactNode } from 'react';
import { Icon } from '../icons';
import { Button } from './Button';

/** Field name to error code, as the `fields` of a `field` ApiOutcome (the API layer maps each to `invalid`). */
export type FieldErrors = Readonly<Record<string, string>>;

/** The one message a rejected field shows. Server text is never shown, whatever the code. */
export const FIELD_MESSAGE = 'This value was not accepted. Check it and try again.';

function hasError(fields: FieldErrors | undefined, name: string): boolean {
  return fields !== undefined && Object.hasOwn(fields, name);
}

export function FieldError({ name, fields }: { name: string; fields?: FieldErrors }) {
  if (!hasError(fields, name)) return null;
  return <p className="ag-field-error" id={`field-${name}-error`}><Icon name="alert" /> {FIELD_MESSAGE}</p>;
}

export function TextField({ label, name, fields, defaultValue, hint, multiline }: {
  label: string; name: string; fields?: FieldErrors; defaultValue?: string; hint?: string; multiline?: boolean;
}) {
  const invalid = hasError(fields, name);
  const control = {
    id: `field-${name}`, name, defaultValue,
    'aria-invalid': invalid ? ('true' as const) : undefined,
    'aria-describedby': invalid ? `field-${name}-error` : undefined,
  };
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={control.id}>{label}</label>
      {multiline ? <textarea className="ag-input ag-textarea" {...control} /> : <input className="ag-input" type="text" {...control} />}
      {hint ? <span className="ag-field-hint">{hint}</span> : null}
      <FieldError name={name} fields={fields} />
    </div>
  );
}

export function SelectField({ label, name, options, defaultValue, fields }: {
  label: string; name: string; options: readonly { value: string; label: string }[]; defaultValue?: string; fields?: FieldErrors;
}): ReactElement {
  const invalid = hasError(fields, name);
  const select = {
    id: `field-${name}`, name, defaultValue,
    'aria-invalid': invalid ? ('true' as const) : undefined,
    'aria-describedby': invalid ? `field-${name}-error` : undefined,
  };
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={select.id}>{label}</label>
      <select className="ag-input" {...select}>
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
      <FieldError name={name} fields={fields} />
    </div>
  );
}

/** Nothing is sent while a submit runs: neither the handler nor the browser's own post. */
const refuseSubmit: FormEventHandler<HTMLFormElement> = event => event.preventDefault();

/**
 * Posts by default, because a submit before the script is ready must not put a field in the address. Pass `get` only for
 * a step whose answer belongs in the address and holds nothing secret. While `busy`, the submit button keeps the focus and
 * every submit is refused, also Enter in a field. An idle form adds no handler, so a server page can render one.
 */
export function Form({ label, fields, submitLabel, busy, method = 'post', onSubmit, children }: {
  label: string; fields?: FieldErrors; submitLabel: string; busy?: boolean; method?: 'get' | 'post';
  onSubmit?: FormEventHandler<HTMLFormElement>; children: ReactNode;
}) {
  const count = fields ? Object.keys(fields).length : 0;
  return (
    <form className="ag-form" aria-label={label} method={method} noValidate onSubmit={busy ? refuseSubmit : onSubmit}>
      {count > 0 ? <p className="ag-form-summary" role="alert">{count === 1 ? '1 field needs' : `${count} fields need`} attention.</p> : null}
      {children}
      <div className="ag-form-actions">
        <Button variant="primary" type="submit" busy={busy}>{submitLabel}</Button>
      </div>
    </form>
  );
}
