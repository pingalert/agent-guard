/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// form field primitives. Every control has a visible label tied by id; help and error
// text are linked with aria-describedby, and an error sets aria-invalid.
import type { InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from 'react';

type FieldText = { id: string; label: ReactNode; help?: ReactNode; error?: ReactNode };

function describedBy(id: string, help: ReactNode, error: ReactNode, extra?: string): string | undefined {
  const ids = [extra, help ? `${id}-help` : '', error ? `${id}-error` : ''].filter(Boolean);
  return ids.length ? ids.join(' ') : undefined;
}

function FieldNotes({ id, help, error }: { id: string; help?: ReactNode; error?: ReactNode }) {
  return <>
    {help ? <p id={`${id}-help`} className="field-help">{help}</p> : null}
    {error ? <p id={`${id}-error`} className="field-error" role="alert">{error}</p> : null}
  </>;
}

/** A labelled slot for any control the caller renders with the same id. */
export function Field({ id, label, help, error, children }: FieldText & { children: ReactNode }) {
  return <div className="field" data-invalid={error ? 'true' : undefined}>
    <label htmlFor={id} className="field-label">{label}</label>
    {children}
    <FieldNotes id={id} help={help} error={error} />
  </div>;
}

export function TextField({ id, label, help, error, className, ...input }: FieldText & InputHTMLAttributes<HTMLInputElement>) {
  return <div className="field" data-invalid={error ? 'true' : undefined}>
    <label htmlFor={id} className="field-label">{label}</label>
    <input {...input} id={id} className={className ? `control ${className}` : 'control'} aria-invalid={error ? 'true' : undefined}
      aria-describedby={describedBy(id, help, error, input['aria-describedby'])} />
    <FieldNotes id={id} help={help} error={error} />
  </div>;
}

export function SelectField({ id, label, help, error, className, children, ...select }: FieldText & SelectHTMLAttributes<HTMLSelectElement>) {
  return <div className="field" data-invalid={error ? 'true' : undefined}>
    <label htmlFor={id} className="field-label">{label}</label>
    <select {...select} id={id} className={className ? `control ${className}` : 'control'} aria-invalid={error ? 'true' : undefined}
      aria-describedby={describedBy(id, help, error, select['aria-describedby'])}>{children}</select>
    <FieldNotes id={id} help={help} error={error} />
  </div>;
}

export function TextAreaField({ id, label, help, error, className, ...area }: FieldText & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <div className="field" data-invalid={error ? 'true' : undefined}>
    <label htmlFor={id} className="field-label">{label}</label>
    <textarea {...area} id={id} className={className ? `control ${className}` : 'control'} aria-invalid={error ? 'true' : undefined}
      aria-describedby={describedBy(id, help, error, area['aria-describedby'])} />
    <FieldNotes id={id} help={help} error={error} />
  </div>;
}

/** Fields side by side, wrapping at narrow widths. */
export function FormGrid({ children }: { children: ReactNode }) {
  return <div className="form-grid">{children}</div>;
}

export function FormActions({ children }: { children: ReactNode }) {
  return <div className="form-actions">{children}</div>;
}
