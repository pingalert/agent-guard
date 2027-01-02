import type { ReactNode } from 'react';

export type DetailField = { label: string; value: ReactNode };

export function DetailPanel({ title, subtitle, actions, fields, children }: {
  title: string; subtitle?: ReactNode; actions?: ReactNode; fields: readonly DetailField[]; children?: ReactNode;
}) {
  return (
    <section className="ag-detail" aria-label={title}>
      <header className="ag-detail-header">
        <div>
          <h2 className="ag-detail-title">{title}</h2>
          {subtitle ? <p className="ag-detail-subtitle">{subtitle}</p> : null}
        </div>
        {actions ? <div className="ag-detail-actions">{actions}</div> : null}
      </header>
      <dl className="ag-detail-fields">
        {fields.map(field => (
          <div className="ag-detail-field" key={field.label}>
            <dt>{field.label}</dt>
            <dd>{field.value}</dd>
          </div>
        ))}
      </dl>
      {children}
    </section>
  );
}
