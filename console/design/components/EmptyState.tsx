import type { ReactNode } from 'react';

export type StateAction = { label: string; href: string };

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: StateAction }) {
  return (
    <div className="ag-empty">
      <p className="ag-empty-title">{title}</p>
      {children ? <div className="ag-state-body">{children}</div> : null}
      {action ? <a className="ag-button" href={action.href}>{action.label}</a> : null}
    </div>
  );
}
