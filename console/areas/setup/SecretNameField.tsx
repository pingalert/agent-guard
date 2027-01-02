import type { ReactElement } from 'react';
import { FieldError, type FieldErrors } from '../../design/components/Form';
import { Icon } from '../../design/icons';
import { SECRET_NAME_TEXT, type SecretNameProblem } from './secret-name';

/** A field for the name of a secret. It takes no value to show: read it on submit with readSecretName, which clears what it refuses. */
export function SecretNameField({ label, name, hint, problem, fields }: {
  label: string; name: string; hint: string; problem?: SecretNameProblem | null; fields?: FieldErrors;
}): ReactElement {
  const refused = problem ?? null;
  const invalid = refused !== null || (fields !== undefined && Object.hasOwn(fields, name));
  const [hintId, errorId] = [`field-${name}-hint`, `field-${name}-error`];
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={`field-${name}`}>{label}</label>
      <input className="ag-input" type="text" id={`field-${name}`} name={name} autoComplete="off" autoCapitalize="none" spellCheck={false}
        aria-invalid={invalid ? 'true' : undefined} aria-describedby={invalid ? `${hintId} ${errorId}` : hintId} />
      <span className="ag-field-hint" id={hintId}>{hint}</span>
      {refused !== null
        ? <p className="ag-field-error" id={errorId} role="alert"><Icon name="alert" /> {SECRET_NAME_TEXT[refused]}</p>
        : <FieldError name={name} fields={fields} />}
    </div>
  );
}
